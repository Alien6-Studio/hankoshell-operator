package controller

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/adoption"
	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func rsaPolicy(t *testing.T, document string) keycloak.InventoryAuthorizationPolicy {
	t.Helper()
	var policy keycloak.InventoryAuthorizationPolicy
	if err := json.Unmarshal([]byte(document), &policy); err != nil {
		t.Fatal(err)
	}
	return policy
}

func rsaState(t *testing.T) *resourceServerAdoptionState {
	t.Helper()
	policy := rsaPolicy(t, `{"id":"p1","name":"readers","type":"role","logic":"POSITIVE","decisionStrategy":"UNANIMOUS","roles":[{"id":"role-1","required":true}],"clients":["client-1"],"groups":[{"id":"g1","extendChildren":true}]}`)
	policy.AssociatedPolicies = []string{"p0"}
	return &resourceServerAdoptionState{
		model: keycloak.AuthorizationModel{
			Scopes:      []keycloak.AuthorizationScope{{Name: "read", Description: "Read"}},
			Resources:   []keycloak.AuthorizationResource{{Name: "docs", DisplayName: "Docs", URIs: []string{"/docs"}, Type: "doc", Scopes: []string{"read"}}},
			Permissions: []keycloak.AuthorizationPermission{{Name: "read-docs", Resources: []string{"docs"}, Scopes: []string{"read"}, Principals: []keycloak.AuthorizationPrincipal{{Kind: "group", Ref: "team", Groups: []keycloak.AuthorizationGroupDefinition{{ID: "g1", ExtendChildren: false}}}}}},
		},
		snapshot: &keycloak.AuthorizationAdoptionSnapshot{
			Client:         &keycloak.ClientOwnershipSnapshot{Application: keycloak.Application{ID: "client-uuid"}},
			ApplicationUID: "app-uid",
			Graph: keycloak.InventoryAuthorizationGraph{
				Scopes:      []keycloak.InventoryAuthorizationScope{{ID: "s1", Name: "read", DisplayName: "Read"}},
				Resources:   []keycloak.InventoryAuthorizationResource{{ID: "r1", Name: "docs", DisplayName: "Docs", URIs: []string{"/docs"}, Type: "doc", Scopes: []keycloak.InventoryAuthorizationScope{{ID: "s1"}}}},
				Policies:    []keycloak.InventoryAuthorizationPolicy{policy},
				Permissions: []keycloak.InventoryAuthorizationPermission{{ID: "perm-1", Name: "read-docs", Type: "scope", Logic: "POSITIVE", DecisionStrategy: "AFFIRMATIVE", Resources: []string{"r1"}, Scopes: []string{"s1", "gone"}, Policies: []string{"p1"}}},
			},
			Selected: keycloak.AuthorizationManagedObjects{
				Scopes:      []keycloak.AuthorizationManagedReference{{Name: "read", ID: "s1"}},
				Resources:   []keycloak.AuthorizationManagedReference{{Name: "docs", ID: "r1"}},
				Permissions: []keycloak.AuthorizationManagedReference{{Name: "read-docs", ID: "perm-1"}},
			},
			DesiredPolicies: []keycloak.InventoryAuthorizationPolicy{policy},
		},
		references: "sha256:refs",
	}
}

func rsaTarget() *api.HankoResourceServer {
	return &api.HankoResourceServer{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "auth", UID: "rs-uid", Generation: 1},
		Spec:       api.HankoResourceServerSpec{RealmRef: "realm", Audience: "https://api.example.test", DisplayName: "API", ApplicationRef: "app", Mode: ModeManage},
	}
}

func TestResourceServerCandidateFacts(t *testing.T) {
	state := rsaState(t)
	candidate := resourceServerCandidate(rsaTarget(), adoption.ProviderIdentity{Origin: "https://kc.example.test", RealmID: "realm-id"}, state)
	if candidate == nil || candidate.CandidateHash == "" {
		t.Fatalf("candidate = %+v", candidate)
	}
	for _, id := range []string{"client-uuid", "s1", "r1", "p1", "perm-1"} {
		if !slices.Contains(candidate.ProviderIdentity.ObjectIDs, id) {
			t.Errorf("object %s missing from provider identity %v", id, candidate.ProviderIdentity.ObjectIDs)
		}
	}
	facts := resourceServerDesiredFacts(rsaTarget(), state)
	identities := map[string]bool{}
	for _, fact := range facts {
		identities[fact.Domain+"/"+fact.Identity] = true
	}
	for _, want := range []string{rsDomainResourceServer + "/client-uuid", "authorization-scope/s1", rsDomainResource + "/r1", rsDomainPermission + "/perm-1", rsDomainDesiredPolicy + "/client-uuid"} {
		if !identities[want] {
			t.Errorf("desired fact %s missing from %v", want, identities)
		}
	}
}

func TestResourceServerAuthorizationReferences(t *testing.T) {
	names := map[string]string{"s1": "read"}
	if got := namedAuthorizationRefs([]string{"s1", "s2"}, names); !slices.Equal(got, []string{"read", "unresolved/s2"}) {
		t.Fatalf("refs = %v", got)
	}
	refs := []keycloak.AuthorizationManagedReference{{Name: "read", ID: "s1"}}
	if authorizationRefID(refs, "read") != "s1" || authorizationRefID(refs, "write") != "" {
		t.Fatal("reference lookup")
	}
	left := keycloak.AuthorizationManagedObjects{ResourceServerID: "rs", Scopes: []keycloak.AuthorizationManagedReference{{Name: "b", ID: "2"}, {Name: "a", ID: "1"}}}
	right := keycloak.AuthorizationManagedObjects{ResourceServerID: "rs", Scopes: []keycloak.AuthorizationManagedReference{{Name: "a", ID: "1"}, {Name: "b", ID: "2"}}}
	if !sameSelectedAuthorization(left, right) {
		t.Fatal("order changed selection")
	}
	if left.Scopes[0].Name != "b" {
		t.Fatal("comparison mutated its input")
	}
	right.Scopes[1].ID = "3"
	if sameSelectedAuthorization(left, right) {
		t.Fatal("different identifiers compared equal")
	}
}

func TestResourceServerAcquisitionEarlyExits(t *testing.T) {
	ctx := context.Background()
	scheme := controllerTestScheme(t)
	absent := rsaTarget()
	reconciler := &HankoResourceServerReconciler{Client: controllerTestClient(scheme)}
	if handled, _, err := reconciler.reconcileResourceServerAcquisition(ctx, absent, nil); !handled || err != nil {
		t.Fatalf("absent target = %v, %v", handled, err)
	}

	stored := rsaTarget()
	kube := controllerTestClient(scheme, stored)
	reconciler = &HankoResourceServerReconciler{Client: kube}
	replaced := rsaTarget()
	replaced.UID = "other"
	if handled, result, err := reconciler.reconcileResourceServerAcquisition(ctx, replaced, nil); !handled || err != nil || result.RequeueAfter != requeueImmediately {
		t.Fatalf("replaced target = %v, %+v, %v", handled, result, err)
	}
	current := &api.HankoResourceServer{}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(stored), current); err != nil {
		t.Fatal(err)
	}
	if handled, _, err := reconciler.reconcileResourceServerAcquisition(ctx, current, nil); handled || err != nil {
		t.Fatalf("manage without writer = %v, %v", handled, err)
	}
	current.Spec.Mode = ModeObserve
	if err := kube.Update(ctx, current); err != nil {
		t.Fatal(err)
	}
	if handled, _, err := reconciler.reconcileResourceServerAcquisition(ctx, current, nil); handled || err != nil {
		t.Fatalf("unrequested adoption = %v, %v", handled, err)
	}
	current.Annotations = map[string]string{adoption.ContractAnnotation: "future", adoption.CandidateAnnotation: "x"}
	if err := kube.Update(ctx, current); err != nil {
		t.Fatal(err)
	}
	if handled, _, err := reconciler.reconcileResourceServerAcquisition(ctx, current, nil); !handled || err != nil {
		t.Fatalf("invalid approval = %v, %v", handled, err)
	}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(stored), current); err != nil {
		t.Fatal(err)
	}
	if reason := conditionReason(current.Status.Conditions, "OwnershipAdopted"); reason != "AdoptionApprovalRequired" {
		t.Fatalf("reason = %q", reason)
	}
}

func TestResourceServerAcquisitionDeletingTarget(t *testing.T) {
	ctx := context.Background()
	deleting := rsaTarget()
	now := metav1.NewTime(time.Now())
	deleting.DeletionTimestamp, deleting.Finalizers = &now, []string{"hanko.sh/test"}
	reconciler := &HankoResourceServerReconciler{Client: controllerTestClient(controllerTestScheme(t), deleting)}
	current := &api.HankoResourceServer{}
	if err := reconciler.Get(ctx, client.ObjectKeyFromObject(deleting), current); err != nil {
		t.Fatal(err)
	}
	if handled, _, err := reconciler.reconcileResourceServerAcquisition(ctx, current, nil); handled || err != nil {
		t.Fatalf("deleting target = %v, %v", handled, err)
	}
}

func TestResourceServerManageGateRequiresApplication(t *testing.T) {
	ctx := context.Background()
	obj := rsaTarget()
	reconciler := &HankoResourceServerReconciler{Client: controllerTestClient(controllerTestScheme(t), obj)}
	if handled, _, err := reconciler.resourceServerManageGate(ctx, obj, nil, adoption.Approval{}); handled || err != nil {
		t.Fatalf("gate without provider = %v, %v", handled, err)
	}
	if handled, _, err := reconciler.resourceServerManageGate(ctx, obj, keycloak.New("http://127.0.0.1:1", "c", "s", keycloak.WithInsecureHTTP()), adoption.Approval{}); !handled || err == nil {
		t.Fatalf("gate without application = %v, %v", handled, err)
	}
	run := &resourceServerAcquisition{r: reconciler, reader: reconciler.Client, current: obj, approval: adoption.Approval{Requested: true}, writer: keycloak.New("http://127.0.0.1:1", "c", "s", keycloak.WithInsecureHTTP())}
	if out := run.checkProtectedApplication(ctx); out == nil || !out.handled || out.err == nil {
		t.Fatalf("protected check without application = %+v", out)
	}
	run.writer = nil
	if out := run.checkProtectedApplication(ctx); out != nil {
		t.Fatalf("protected check without writer = %+v", out)
	}
}

func TestResourceServerAcquisitionRequiresSource(t *testing.T) {
	ctx := context.Background()
	obj := rsaTarget()
	obj.Spec.Mode = ModeObserve
	obj.Annotations = map[string]string{adoption.SourceAnnotation: "missing", adoption.ContractAnnotation: string(adoption.Version), adoption.CandidateAnnotation: "sha256:" + strings.Repeat("a", 64)}
	kube := controllerTestClient(controllerTestScheme(t), obj)
	reconciler := &HankoResourceServerReconciler{Client: kube}
	current := &api.HankoResourceServer{}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(obj), current); err != nil {
		t.Fatal(err)
	}
	if handled, _, err := reconciler.reconcileResourceServerAcquisition(ctx, current, nil); !handled || err != nil {
		t.Fatalf("sourceless adoption = %v, %v", handled, err)
	}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(obj), current); err != nil {
		t.Fatal(err)
	}
	if reason := conditionReason(current.Status.Conditions, "OwnershipAdopted"); reason != "AdoptionIdentityChanged" {
		t.Fatalf("reason = %q", reason)
	}
}
