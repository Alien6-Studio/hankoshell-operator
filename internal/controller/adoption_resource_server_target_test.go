package controller

import (
	"context"
	"errors"
	"slices"
	"testing"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/adoption"
	"github.com/Alien6-Studio/hankoshell-operator/internal/authorization"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func inventoryResourceServer(name, app string) *api.HankoResourceServer {
	return &api.HankoResourceServer{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "auth"}, Spec: api.HankoResourceServerSpec{RealmRef: "realm", ApplicationRef: app}}
}

func TestFindResourceServerInventoryTarget(t *testing.T) {
	ctx := context.Background()
	scheme := controllerTestScheme(t)
	app := &api.HankoApplication{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "auth"}, Spec: api.HankoApplicationSpec{RealmRef: "realm", ClientID: "api"}}
	r := &HankoImportReconciler{Client: controllerTestClient(scheme, app, inventoryResourceServer("rs", "app"), inventoryResourceServer("other", "elsewhere"))}
	item := newInventoryItem("resource-server", "realm", "id", "api")
	target := &adoption.TargetIdentity{}
	if obj := r.findInventoryTargetObject(ctx, "auth", item, target, nil); obj == nil || obj.GetName() != "rs" || target.Kind != "HankoResourceServer" {
		t.Fatalf("target = %v, %+v", obj, target)
	}
	r = &HankoImportReconciler{Client: controllerTestClient(scheme, app, inventoryResourceServer("rs", "app"), inventoryResourceServer("twin", "app"))}
	item = newInventoryItem("resource-server", "realm", "id", "api")
	if obj := r.findResourceServerInventoryTarget(ctx, "auth", item, &adoption.TargetIdentity{}); obj != nil || !slices.Contains(desiredFindings(item), "target_ambiguous") {
		t.Fatalf("ambiguous target = %v, %v", obj, desiredFindings(item))
	}
	for _, failing := range []string{"HankoApplicationList", "HankoResourceServerList"} {
		kube := fake.NewClientBuilder().WithScheme(scheme).WithObjects(app).WithInterceptorFuncs(interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, isApps := list.(*api.HankoApplicationList); isApps == (failing == "HankoApplicationList") {
					return errors.New("list refused")
				}
				return c.List(ctx, list, opts...)
			},
		}).Build()
		item = newInventoryItem("resource-server", "realm", "id", "api")
		if obj := (&HankoImportReconciler{Client: kube}).findResourceServerInventoryTarget(ctx, "auth", item, &adoption.TargetIdentity{}); obj != nil || !slices.Contains(desiredFindings(item), "target_read_failed") {
			t.Fatalf("%s failure = %v, %v", failing, obj, desiredFindings(item))
		}
	}
}

type explanationOnlyDriver struct{}

func (explanationOnlyDriver) Capabilities(context.Context, string) (authorization.Capabilities, error) {
	return authorization.Capabilities{}, nil
}
func (explanationOnlyDriver) Observe(context.Context, authorization.Plan) (authorization.State, error) {
	return authorization.State{}, nil
}
func (explanationOnlyDriver) Reconcile(context.Context, authorization.Plan, authorization.ManagedObjects) (authorization.State, error) {
	return authorization.State{}, nil
}
func (explanationOnlyDriver) DeleteOwned(context.Context, authorization.Model, authorization.ManagedObjects, string) error {
	return nil
}

func TestExplanationEvidenceWithoutProvenanceReader(t *testing.T) {
	obj := rsaTarget()
	r := &HankoResourceServerReconciler{Client: controllerTestClient(controllerTestScheme(t))}
	if evidence := r.explanationEvidence(context.Background(), obj, explanationOnlyDriver{}, nil); !evidence.Complete {
		t.Fatalf("no principals = %+v", evidence)
	}
	obj.Spec.Permissions = []api.AuthorizationPermission{{Name: "read", Principals: []api.AuthorizationPrincipal{{Kind: "realm_role", Ref: "reader"}}}}
	if evidence := r.explanationEvidence(context.Background(), obj, explanationOnlyDriver{}, nil); evidence.Complete || len(evidence.Findings) != 1 {
		t.Fatalf("unreadable provenance = %+v", evidence)
	}
}
