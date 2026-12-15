package controller

import (
	"context"
	"testing"
	"time"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
)

func lifecycleWorkloadTrust() *api.HankoWorkloadTrust {
	return &api.HankoWorkloadTrust{ObjectMeta: metav1.ObjectMeta{Name: "trust", Namespace: "auth", UID: "trust-uid"}, Spec: api.HankoWorkloadTrustSpec{SourceRef: "primary", RealmRef: "realm"}}
}

func TestReadTrustImport(t *testing.T) {
	ctx := context.Background()
	matching := &api.HankoImport{ObjectMeta: metav1.ObjectMeta{Name: "matching", Namespace: "auth"}, Spec: api.HankoImportSpec{SourceRef: "primary"}}
	other := &api.HankoImport{ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: "auth"}, Spec: api.HankoImportSpec{SourceRef: "secondary"}}
	kube := controllerTestClient(controllerTestScheme(t), matching, other)
	r := &HankoWorkloadTrustReconciler{Client: kube, APIReader: kube}
	s := &workloadSnapshot{trust: *lifecycleWorkloadTrust()}
	if err := r.readTrustImport(ctx, s); err != nil || len(s.imports) != 0 {
		t.Fatalf("unlabelled trust = %v, %v", s.imports, err)
	}
	for name, want := range map[string]string{"matching": "", "other": "SourceUnavailable", "missing": "SourceUnavailable"} {
		s = &workloadSnapshot{trust: *lifecycleWorkloadTrust()}
		s.trust.Labels = map[string]string{importedByLabel: name}
		err := r.readTrustImport(ctx, s)
		if want == "" && (err != nil || len(s.imports) != 1) || want != "" && trustReason(err) != want {
			t.Errorf("%s: imports = %v, err = %v", name, s.imports, err)
		}
	}
}

func TestReleaseObservedWorkloadTrust(t *testing.T) {
	ctx := context.Background()
	trust := lifecycleWorkloadTrust()
	controllerutil.AddFinalizer(trust, workloadTrustFinalizer)
	kube := controllerTestClient(controllerTestScheme(t), trust)
	r := &HankoWorkloadTrustReconciler{Client: kube, APIReader: kube}
	current := &api.HankoWorkloadTrust{}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(trust), current); err != nil {
		t.Fatal(err)
	}
	if handled, _, err := r.releaseObservedWorkloadTrust(ctx, current, false); handled || err != nil {
		t.Fatalf("managed trust = %v, %v", handled, err)
	}
	if handled, result, err := r.releaseObservedWorkloadTrust(ctx, current, true); !handled || err != nil || result.RequeueAfter != requeueImmediately || controllerutil.ContainsFinalizer(current, workloadTrustFinalizer) {
		t.Fatalf("observed trust = %v, %+v, %v", handled, result, err)
	}
	now := metav1.NewTime(time.Now())
	current.DeletionTimestamp = &now
	if handled, _, err := r.releaseObservedWorkloadTrust(ctx, current, true); !handled || err != nil {
		t.Fatalf("deleting observed trust = %v, %v", handled, err)
	}
}

func TestDeleteWorkloadTrustConflicts(t *testing.T) {
	ctx := context.Background()
	trust := lifecycleWorkloadTrust()
	kube := fake.NewClientBuilder().WithScheme(controllerTestScheme(t)).WithObjects(trust).WithStatusSubresource(&api.HankoWorkloadTrust{}).Build()
	r := &HankoWorkloadTrustReconciler{Client: kube, APIReader: kube}
	for name, s := range map[string]*workloadSnapshot{
		"lost checkpoint":  {trust: *trust},
		"foreign provider": {trust: *trust, provider: &keycloak.KubernetesTrust{Config: keycloak.KubernetesTrustConfig{Owner: "other"}}},
	} {
		if err := kube.Get(ctx, client.ObjectKeyFromObject(trust), &s.trust); err != nil {
			t.Fatal(err)
		}
		if _, err := r.deleteWorkloadTrust(ctx, s); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		current := &api.HankoWorkloadTrust{}
		if err := kube.Get(ctx, client.ObjectKeyFromObject(trust), current); err != nil {
			t.Fatal(err)
		}
		if reason := conditionReason(current.Status.Conditions, "Ready"); reason != "CleanupConflict" {
			t.Errorf("%s: reason = %q", name, reason)
		}
	}
}
