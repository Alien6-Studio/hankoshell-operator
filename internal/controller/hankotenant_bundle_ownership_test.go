package controller

import (
	"context"
	"errors"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func bundleOwnershipObject(operations ...metav1.ManagedFieldsOperationType) bundleObject {
	current := &unstructured.Unstructured{}
	current.SetAPIVersion("v1")
	current.SetKind("ConfigMap")
	current.SetName("bundle")
	current.SetNamespace("tenant")
	current.SetUID("cm-uid")
	current.SetResourceVersion("7")
	fields := []metav1.ManagedFieldsEntry{{Manager: "kubectl", Operation: metav1.ManagedFieldsOperationUpdate}, {Manager: bundleFieldManager, Operation: metav1.ManagedFieldsOperationUpdate, Subresource: "status"}}
	for _, operation := range operations {
		fields = append(fields, metav1.ManagedFieldsEntry{Manager: bundleFieldManager, Operation: operation})
	}
	current.SetManagedFields(fields)
	return bundleObject{desired: current.DeepCopy(), current: current}
}

func TestBundleOwnershipTransition(t *testing.T) {
	ctx := context.Background()
	if err := (&HankoTenantReconciler{}).applyBundleObject(ctx, bundleOwnershipObject(metav1.ManagedFieldsOperationUpdate, metav1.ManagedFieldsOperationApply), nil); bundleApplyReason(err) != "BundleObjectConflict" || err.Error() == "" {
		t.Fatalf("ambiguous ownership = %v", err)
	}
	fields := bundleOwnershipObject(metav1.ManagedFieldsOperationUpdate).current.GetManagedFields()
	if changed, applied := transitionBundleManagedFields(fields); !changed || applied || fields[0].Operation != metav1.ManagedFieldsOperationUpdate || fields[1].Operation != metav1.ManagedFieldsOperationUpdate {
		t.Fatalf("transition touched foreign entries: %+v", fields)
	}
	stop := errors.New("guard")
	if err := (&HankoTenantReconciler{}).applyBundleObject(ctx, bundleOwnershipObject(metav1.ManagedFieldsOperationUpdate), func() error { return stop }); !errors.Is(err, stop) {
		t.Fatalf("guard bypassed = %v", err)
	}
	var patches int
	kube := fake.NewClientBuilder().WithScheme(controllerTestScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
		Patch: func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
			patches++
			return errors.New("refused")
		},
	}).Build()
	if err := (&HankoTenantReconciler{Client: kube}).applyBundleObject(ctx, bundleOwnershipObject(metav1.ManagedFieldsOperationUpdate), nil); err == nil || patches != 1 {
		t.Fatalf("refused transition = %v after %d patches", err, patches)
	}
	if err := (&HankoTenantReconciler{Client: kube}).applyBundleObject(ctx, bundleOwnershipObject(metav1.ManagedFieldsOperationApply), func() error { return stop }); !errors.Is(err, stop) || patches != 1 {
		t.Fatalf("applied ownership = %v after %d patches", err, patches)
	}
}
