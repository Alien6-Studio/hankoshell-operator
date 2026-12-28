package controller_test

import (
	"context"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	hankoshv1alpha1 "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/controller"
)

const issuerTestNamespace = "auth"

func issuerTestRealm(name string) *hankoshv1alpha1.HankoRealm {
	return &hankoshv1alpha1.HankoRealm{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: issuerTestNamespace}}
}

func issuerDeclaration(name, host, realm string) *hankoshv1alpha1.HankoIssuer {
	return &hankoshv1alpha1.HankoIssuer{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: issuerTestNamespace},
		Spec:       hankoshv1alpha1.HankoIssuerSpec{Host: host, RealmRef: realm},
	}
}

// reconcileIssuers reconciles every declaration beside the API Deployment and
// fails if the controller attempts any Deployment write.
func reconcileIssuers(t *testing.T, realms []client.Object, issuers ...*hankoshv1alpha1.HankoIssuer) map[string]hankoshv1alpha1.HankoIssuerStatus {
	t.Helper()
	objects := append([]client.Object{&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "hanko-api", Namespace: issuerTestNamespace}}}, realms...)
	for _, issuer := range issuers {
		objects = append(objects, issuer)
	}
	refuseDeployment := func(object client.Object) {
		if _, deployment := object.(*appsv1.Deployment); deployment {
			t.Errorf("issuer controller wrote Deployment %s", object.GetName())
		}
	}
	c := fake.NewClientBuilder().
		WithScheme(newScheme(t)).
		WithObjects(objects...).
		WithStatusSubresource(&hankoshv1alpha1.HankoIssuer{}).
		WithInterceptorFuncs(interceptor.Funcs{
			Patch: func(ctx context.Context, inner client.WithWatch, object client.Object, patch client.Patch, options ...client.PatchOption) error {
				refuseDeployment(object)
				return inner.Patch(ctx, object, patch, options...)
			},
			Update: func(ctx context.Context, inner client.WithWatch, object client.Object, options ...client.UpdateOption) error {
				refuseDeployment(object)
				return inner.Update(ctx, object, options...)
			},
		}).
		Build()
	r := &controller.HankoIssuerReconciler{Client: c}
	statuses := make(map[string]hankoshv1alpha1.HankoIssuerStatus, len(issuers))
	for _, issuer := range issuers {
		key := client.ObjectKeyFromObject(issuer)
		if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: key}); err != nil {
			t.Fatalf("Reconcile %s: %v", issuer.Name, err)
		}
		var reconciled hankoshv1alpha1.HankoIssuer
		if err := c.Get(context.Background(), key, &reconciled); err != nil {
			t.Fatal(err)
		}
		statuses[issuer.Name] = reconciled.Status
	}
	return statuses
}

func TestHankoIssuerPublishesCanonicalHostWithoutWritingTheAPIDeployment(t *testing.T) {
	statuses := reconcileIssuers(t, []client.Object{issuerTestRealm("alien6")},
		issuerDeclaration("hanko", "Auth.Hanko.sh", "alien6"),
		issuerDeclaration("demo", "auth.demo.example:8443", "alien6"))
	for name, host := range map[string]string{"hanko": "auth.hanko.sh", "demo": "auth.demo.example:8443"} {
		status := statuses[name]
		if status.Phase != "Ready" || status.ConfiguredHost != host {
			t.Errorf("issuer %s status = %+v", name, status)
		}
		if condition := meta.FindStatusCondition(status.Conditions, "Allowlisted"); condition == nil || condition.Status != metav1.ConditionTrue || condition.Reason != "Configured" {
			t.Errorf("issuer %s condition = %+v", name, condition)
		}
	}
}

func TestHankoIssuerDeletionNeedsNoCleanup(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(newScheme(t)).Build()
	r := &controller.HankoIssuerReconciler{Client: c}
	request := ctrl.Request{NamespacedName: types.NamespacedName{Name: "gone", Namespace: issuerTestNamespace}}
	result, err := r.Reconcile(context.Background(), request)
	if err != nil || !result.IsZero() {
		t.Fatalf("Reconcile deletion = %+v, %v", result, err)
	}
}

// TestSecurityHankoIssuerPublishesOnlyValidatedBindings keeps an unusable
// declaration out of status.configuredHost, the value the API release renders
// its host-to-realm registry from.
func TestSecurityHankoIssuerPublishesOnlyValidatedBindings(t *testing.T) {
	statuses := reconcileIssuers(t, []client.Object{issuerTestRealm("alien6")},
		issuerDeclaration("wildcard", "*.example.com", "alien6"),
		issuerDeclaration("orphan", "auth.other.example", "missing"),
		issuerDeclaration("valid", "auth.demo.example", "alien6"))
	for _, name := range []string{"wildcard", "orphan"} {
		status := statuses[name]
		if status.Phase != "Error" || status.ConfiguredHost != "" {
			t.Errorf("issuer %s status = %+v", name, status)
		}
		if condition := meta.FindStatusCondition(status.Conditions, "Allowlisted"); condition == nil || condition.Reason != "InvalidIssuer" {
			t.Errorf("issuer %s condition = %+v", name, condition)
		}
	}
	if statuses["valid"].ConfiguredHost != "auth.demo.example" {
		t.Errorf("valid issuer status = %+v", statuses["valid"])
	}
}
