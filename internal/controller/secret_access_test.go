package controller

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/iamcontract"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

const remoteRefusalSentinel = "remote-refusal-sentinel"

func refusedSecret(name string) error {
	return apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, name, errors.New(remoteRefusalSentinel))
}

func projectionTarget(namespace string) api.ApplicationSecretProjection {
	return api.ApplicationSecretProjection{Namespace: namespace, Name: "hanko-app-portal"}
}

// projectionAccessFixture serves an application projected to "frontend" whose
// status also records the given removed targets. Reads and patches are refused in
// the listed namespaces.
func projectionAccessFixture(t *testing.T, denyRead, denyPatch []string, removed ...string) (*HankoApplicationReconciler, *api.HankoApplication, client.Client, *events.FakeRecorder) {
	t.Helper()
	app := &api.HankoApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "portal", Namespace: "auth", UID: "app-uid"},
		Spec:       api.HankoApplicationSpec{ClientID: "portal", Type: "web", ClientSecretProjections: []api.ApplicationSecretProjection{projectionTarget("frontend")}},
	}
	objects := []client.Object{app}
	for _, namespace := range append([]string{"frontend"}, removed...) {
		if namespace != "frontend" {
			app.Status.ManagedClientSecretProjections = append(app.Status.ManagedClientSecretProjections, projectionTarget(namespace))
		}
		objects = append(objects, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "hanko-app-portal", Namespace: namespace, UID: types.UID("projection-" + namespace), Labels: map[string]string{clientSecretProjectionLabel: "true"}, Annotations: secretProjectionAnnotations(app)},
			Data:       map[string][]byte{"client_secret": []byte("previous")},
		})
	}
	scheme := controllerTestScheme(t)
	direct := controllerTestClient(scheme, objects...)
	guarded := interceptor.NewClient(direct.(client.WithWatch), interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, secret := obj.(*corev1.Secret); secret && slices.Contains(denyRead, key.Namespace) {
				return refusedSecret(key.Name)
			}
			return c.Get(ctx, key, obj, opts...)
		},
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			if _, secret := obj.(*corev1.Secret); secret && slices.Contains(denyPatch, obj.GetNamespace()) {
				return refusedSecret(obj.GetName())
			}
			return c.Patch(ctx, obj, patch, opts...)
		},
	})
	recorder := events.NewFakeRecorder(8)
	return &HankoApplicationReconciler{Client: direct, SecretProjectionClient: guarded, Scheme: scheme, Recorder: recorder}, app, direct, recorder
}

func projectedCredential(t *testing.T, c client.Client, namespace string) string {
	t.Helper()
	var secret corev1.Secret
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: namespace, Name: "hanko-app-portal"}, &secret); err != nil {
		t.Fatal(err)
	}
	return string(secret.Data["client_secret"])
}

func requireProjectionCondition(t *testing.T, app *api.HankoApplication, status metav1.ConditionStatus, reason, mention string) {
	t.Helper()
	condition := meta.FindStatusCondition(app.Status.Conditions, "SecretProjections")
	if condition == nil || condition.Status != status || condition.Reason != reason || !strings.Contains(condition.Message, mention) {
		t.Fatalf("SecretProjections condition = %#v", condition)
	}
	if strings.Contains(condition.Message, remoteRefusalSentinel) {
		t.Fatal("API server response exposed in status")
	}
}

func TestUnreachableRemovedProjectionDoesNotBlockTheOthers(t *testing.T) {
	r, app, c, _ := projectionAccessFixture(t, []string{"gone"}, nil, "gone", "worker")
	if err := r.reconcileSecretProjections(context.Background(), app, "current", nil); err != nil {
		t.Fatal(err)
	}
	if projectedCredential(t, c, "frontend") != "current" || projectedCredential(t, c, "worker") != "" {
		t.Fatal("reachable projections were not reconciled")
	}
	want := []api.ApplicationSecretProjection{projectionTarget("frontend"), projectionTarget("gone")}
	if !slices.Equal(app.Status.ManagedClientSecretProjections, want) {
		t.Fatalf("recorded projections = %#v", app.Status.ManagedClientSecretProjections)
	}
	requireProjectionCondition(t, app, metav1.ConditionFalse, "RemovedProjectionUnreachable", "gone/hanko-app-portal")

	// Restored access clears the retained entry without any other action.
	r.SecretProjectionClient = c
	if err := r.reconcileSecretProjections(context.Background(), app, "current", nil); err != nil {
		t.Fatal(err)
	}
	if projectedCredential(t, c, "gone") != "" || !slices.Equal(app.Status.ManagedClientSecretProjections, want[:1]) {
		t.Fatal("projection was not cleared once reachable")
	}
	requireProjectionCondition(t, app, metav1.ConditionTrue, "Synced", "1 client secret")
}

func TestReleaseAnnotationOnlyDropsUnreachableRemovedProjections(t *testing.T) {
	r, app, c, recorder := projectionAccessFixture(t, []string{"gone"}, nil, "gone", "worker")
	app.Annotations = map[string]string{releaseSecretProjectionsAnnotation: "frontend/hanko-app-portal, gone/hanko-app-portal, worker/hanko-app-portal"}
	if err := r.reconcileSecretProjections(context.Background(), app, "current", nil); err != nil {
		t.Fatal(err)
	}
	if projectedCredential(t, c, "worker") != "" || projectedCredential(t, c, "frontend") != "current" {
		t.Fatal("annotation bypassed a reachable projection")
	}
	if !slices.Equal(app.Status.ManagedClientSecretProjections, []api.ApplicationSecretProjection{projectionTarget("frontend")}) {
		t.Fatalf("recorded projections = %#v", app.Status.ManagedClientSecretProjections)
	}
	requireProjectionCondition(t, app, metav1.ConditionTrue, "Synced", "")
	if len(recorder.Events) != 1 || !strings.Contains(<-recorder.Events, "SecretProjectionReleased") {
		t.Fatal("release was not reported once")
	}
}

func TestDeclaredProjectionRefusalIsNamedAndBlocks(t *testing.T) {
	for _, tc := range []struct {
		name, reason, mention string
		read, patch           []string
	}{
		{"read", credentialReadDenied, "refused to read Secret frontend/hanko-app-portal", []string{"frontend"}, nil},
		{"write", credentialWriteDenied, "refused to update Secret frontend/hanko-app-portal", nil, []string{"frontend"}},
		{"stale-write", credentialWriteDenied, "Secret worker/hanko-app-portal", nil, []string{"worker"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, app, _, _ := projectionAccessFixture(t, tc.read, tc.patch, "worker")
			err := r.reconcileSecretProjections(context.Background(), app, "current", nil)
			if err == nil || iamFailureReason(iamcontract.SafeError(err), "ReconcileFailed") != tc.reason {
				t.Fatalf("refusal = %v", err)
			}
			if safe := iamcontract.SafeError(err).Error(); !strings.Contains(safe, tc.mention) || strings.Contains(safe, remoteRefusalSentinel) {
				t.Fatalf("public message = %q", safe)
			}
			if !slices.Contains(app.Status.ManagedClientSecretProjections, projectionTarget("worker")) {
				t.Fatal("uncleared projection was forgotten")
			}
			requireProjectionCondition(t, app, metav1.ConditionFalse, tc.reason, tc.mention)
		})
	}
}

func TestApplicationDeletionSkipsOnlyUnreadableProjections(t *testing.T) {
	r, app, c, recorder := projectionAccessFixture(t, []string{"gone"}, nil, "gone", "worker")
	if err := r.cleanupSecretProjections(context.Background(), app); err != nil {
		t.Fatal(err)
	}
	if projectedCredential(t, c, "frontend") != "" || projectedCredential(t, c, "worker") != "" {
		t.Fatal("reachable copies kept a credential")
	}
	if len(recorder.Events) != 1 || !strings.Contains(<-recorder.Events, "SecretProjectionNotCleared") {
		t.Fatal("skipped projection was not reported once")
	}
	r, app, _, _ = projectionAccessFixture(t, nil, []string{"worker"}, "worker")
	if err := r.cleanupSecretProjections(context.Background(), app); secretFailureReason(err, "") != credentialWriteDenied {
		t.Fatalf("refused clear = %v", err)
	}
}

func TestCanonicalCredentialRefusalNamesOperationAndSecret(t *testing.T) {
	for _, operation := range []string{"read", "create", "update"} {
		t.Run(operation, func(t *testing.T) {
			app, secret := credentialFixture()
			objects := []client.Object{app}
			if operation != "create" {
				objects = append(objects, secret)
			}
			scheme := controllerTestScheme(t)
			refuse := func(match string) error {
				if match == operation {
					return refusedSecret(secret.Name)
				}
				return nil
			}
			kube := interceptor.NewClient(controllerTestClient(scheme, objects...).(client.WithWatch), interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if err := refuse("read"); err != nil {
						return err
					}
					return c.Get(ctx, key, obj, opts...)
				},
				Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
					return refuse("create")
				},
				Patch: func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
					return refuse("update")
				},
			})
			r := &HankoApplicationReconciler{Client: kube, Scheme: scheme}
			err := iamcontract.SafeError(r.upsertSecret(context.Background(), app, "new", nil))
			want := "Kubernetes refused to " + operation + " Secret auth/" + secret.Name
			if err == nil || !strings.HasPrefix(err.Error(), want) || strings.Contains(err.Error(), remoteRefusalSentinel) {
				t.Fatalf("message = %v", err)
			}
			reason := credentialWriteDenied
			if operation == "read" {
				reason = credentialReadDenied
			}
			if iamFailureReason(err, "ReconcileFailed") != reason || !apierrors.IsForbidden(err) {
				t.Fatalf("reason = %s", iamFailureReason(err, "ReconcileFailed"))
			}
		})
	}
}

func TestSecretAccessErrorTypesOnlyRefusals(t *testing.T) {
	key := client.ObjectKey{Namespace: "auth", Name: "credential"}
	invalid := apierrors.NewInvalid(schema.GroupKind{Kind: "Secret"}, key.Name, nil)
	conflict := apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, key.Name, errors.New("changed"))
	if _, denied := deniedSecretAccess(secretAccessError("update", key, invalid)); !denied {
		t.Fatal("admission refusal not typed")
	}
	if secretAccessError("read", key, invalid) != error(invalid) || secretAccessError("update", key, conflict) != error(conflict) || secretAccessError("read", key, nil) != nil {
		t.Fatal("unrelated outcome changed")
	}
	if secretFailureReason(conflict, "SecretWriteFailed") != "SecretWriteFailed" {
		t.Fatal("caller reason lost")
	}
}

func TestServiceAccountCredentialRefusalIsReported(t *testing.T) {
	scheme := controllerTestScheme(t)
	sa := &api.HankoServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "worker", Namespace: "auth", UID: "sa-uid"}, Spec: api.HankoServiceAccountSpec{ClientID: "worker"}}
	kube := interceptor.NewClient(controllerTestClient(scheme, sa).(client.WithWatch), interceptor.Funcs{
		Create: func(_ context.Context, _ client.WithWatch, obj client.Object, _ ...client.CreateOption) error {
			return refusedSecret(obj.GetName())
		},
	})
	r := &HankoServiceAccountReconciler{Client: kube, Scheme: scheme}
	err := r.upsertSASecret(context.Background(), sa, "new")
	if secretFailureReason(err, "SecretWriteFailed") != credentialWriteDenied || strings.Contains(err.Error(), remoteRefusalSentinel) {
		t.Fatalf("refusal = %v", err)
	}
}

func TestClientSecretRevisionFollowsReplacementRotationAndKey(t *testing.T) {
	secret := corev1.Secret{ObjectMeta: metav1.ObjectMeta{UID: "uid", ResourceVersion: "7"}, Data: map[string][]byte{"key": []byte("confidential-value")}}
	base := clientSecretRevision(&secret, "key")
	if strings.Contains(base, "confidential-value") {
		t.Fatal("the revision exposes the secret value")
	}
	rotated, replaced := secret, secret
	rotated.ResourceVersion = "8"
	replaced.UID = "other"
	for name, got := range map[string]string{
		"rotated": clientSecretRevision(&rotated, "key"), "replaced": clientSecretRevision(&replaced, "key"), "other key": clientSecretRevision(&secret, "other"),
	} {
		if got == base {
			t.Errorf("%s: revision unchanged", name)
		}
	}
	if clientSecretRevision(&secret, "key") != base {
		t.Error("the revision is not stable")
	}
}
