package keycloak

import (
	"errors"
	"testing"
)

func TestResourcePermissionIndexAndMerge(t *testing.T) {
	if _, err := indexResourcePermissions([]authorizationPermissionRepresentation{{ID: "p"}, {ID: "p"}}); !errors.Is(err, ErrAdoptionPrecondition) {
		t.Fatalf("duplicate id = %v", err)
	}
	if _, err := indexResourcePermissions([]authorizationPermissionRepresentation{{}}); !errors.Is(err, ErrAdoptionPrecondition) {
		t.Fatalf("empty id = %v", err)
	}
	byID, err := indexResourcePermissions([]authorizationPermissionRepresentation{{ID: "p", Name: "read", Resources: []string{"r"}}})
	if err != nil || byID["p"].Type != "resource" {
		t.Fatalf("index = %v, %v", byID, err)
	}
	graph := InventoryAuthorizationGraph{
		Permissions: []InventoryAuthorizationPermission{{ID: "s", Name: "scoped", Type: "scope"}, {ID: "p", Name: "read", Type: "resource"}},
		Policies:    []InventoryAuthorizationPolicy{{ID: "p", AssociatedPolicies: []string{"pol"}}},
	}
	if err := mergeResourcePermissions(&graph, byID); err != nil {
		t.Fatal(err)
	}
	if got := graph.Permissions[1]; len(got.Resources) != 1 || len(got.Policies) != 1 || got.Policies[0] != "pol" {
		t.Fatalf("merged = %+v", got)
	}
	graph.Permissions[1].Name = "renamed"
	if err := mergeResourcePermissions(&graph, byID); !errors.Is(err, ErrAdoptionPrecondition) {
		t.Fatalf("renamed permission = %v", err)
	}
	if err := mergeResourcePermissions(&graph, nil); !errors.Is(err, ErrAdoptionPrecondition) {
		t.Fatalf("unlisted permission = %v", err)
	}
}

func TestSelectAuthorizationLeavesAndPermissions(t *testing.T) {
	model := AuthorizationModel{
		Scopes:      []AuthorizationScope{{Name: "read"}, {Name: "absent"}},
		Resources:   []AuthorizationResource{{Name: "doc"}},
		Permissions: []AuthorizationPermission{{Name: "can-read"}},
	}
	s := &AuthorizationAdoptionSnapshot{Graph: InventoryAuthorizationGraph{
		Scopes:      []InventoryAuthorizationScope{{ID: "s-1", Name: "read"}, {ID: "s-2", Name: "write"}},
		Resources:   []InventoryAuthorizationResource{{ID: "r-1", Name: "doc"}},
		Permissions: []InventoryAuthorizationPermission{{ID: "p-1", Name: "can-read", Type: "scope"}},
	}}
	selectAuthorizationLeaves(model, s)
	if err := selectAuthorizationPermissions(model, s); err != nil {
		t.Fatal(err)
	}
	if len(s.Selected.Scopes) != 1 || s.Selected.Scopes[0].ID != "s-1" || len(s.Selected.Resources) != 1 || len(s.Selected.Permissions) != 1 || len(s.selected) != 3 {
		t.Fatalf("selected = %+v / %+v", s.Selected, s.selected)
	}
	if s.selected[1].path != "/resource" || s.selected[2].path != "/permission/scope" {
		t.Fatalf("paths = %+v", s.selected)
	}
	s.Graph.Permissions[0].Type = "resource"
	if err := selectAuthorizationPermissions(model, s); !errors.Is(err, ErrAdoptionPrecondition) {
		t.Fatalf("resource permission = %v", err)
	}
}

func TestSelectMatchingPolicies(t *testing.T) {
	want := desiredAuthorizationPolicy{logical: "role-reader", kind: "role", payload: authorizationPolicyRepresentation{Name: "reader"}}
	s := &AuthorizationAdoptionSnapshot{Graph: InventoryAuthorizationGraph{Policies: []InventoryAuthorizationPolicy{{ID: "x", Name: "other"}, {ID: "pol", Name: "reader", Type: "role"}}}}
	if err := selectMatchingPolicies(s, want); err != nil || len(s.Selected.Policies) != 1 || s.selected[0].path != "/policy/role" {
		t.Fatalf("selected = %+v, %v", s.Selected, err)
	}
	for name, policy := range map[string]InventoryAuthorizationPolicy{
		"other type":     {ID: "pol", Name: "reader", Type: "client"},
		"incomplete":     {ID: "pol", Name: "reader", Type: "role", Incomplete: true},
		"negative logic": {ID: "pol", Name: "reader", Type: "role", Logic: "NEGATIVE"},
	} {
		s := &AuthorizationAdoptionSnapshot{Graph: InventoryAuthorizationGraph{Policies: []InventoryAuthorizationPolicy{policy}}}
		if err := selectMatchingPolicies(s, want); !errors.Is(err, ErrAdoptionPrecondition) {
			t.Fatalf("%s = %v", name, err)
		}
	}
}

func TestAuthorizationIncomingDependencies(t *testing.T) {
	owned := AuthorizationManagedObjects{Scopes: []AuthorizationManagedReference{{Name: "read", ID: "s-1"}}, Policies: []AuthorizationManagedReference{{Name: "pol", ID: "pol"}}}
	clean := InventoryAuthorizationGraph{
		Resources:   []InventoryAuthorizationResource{{ID: "r-own", Scopes: []InventoryAuthorizationScope{{ID: "s-2"}}}},
		Policies:    []InventoryAuthorizationPolicy{{ID: "pol", AssociatedPolicies: []string{"foreign"}}},
		Permissions: []InventoryAuthorizationPermission{{ID: "p", Scopes: []string{"s-2"}}},
	}
	if err := authorizationIncomingDependencies(clean, owned); err != nil {
		t.Fatal(err)
	}
	for name, graph := range map[string]InventoryAuthorizationGraph{
		"resource":   {Resources: []InventoryAuthorizationResource{{ID: "r", Scopes: []InventoryAuthorizationScope{{ID: "s-1"}}}}},
		"policy":     {Policies: []InventoryAuthorizationPolicy{{ID: "x", AssociatedPolicies: []string{"pol"}}}},
		"permission": {Permissions: []InventoryAuthorizationPermission{{ID: "p", Policies: []string{"pol"}}}},
	} {
		if err := authorizationIncomingDependencies(graph, owned); !errors.Is(err, ErrAuthorizationOwnershipConflict) {
			t.Fatalf("%s edge = %v", name, err)
		}
	}
	if err := authorizationIncomingDependencies(InventoryAuthorizationGraph{Policies: []InventoryAuthorizationPolicy{{ID: "x", Incomplete: true}}}, owned); !errors.Is(err, ErrAdoptionPrecondition) {
		t.Fatalf("incomplete policy = %v", err)
	}
	owned.Permissions = []AuthorizationManagedReference{{Name: "dup", ID: "s-1"}}
	if err := authorizationIncomingDependencies(clean, owned); !errors.Is(err, ErrAdoptionPrecondition) {
		t.Fatalf("duplicate selection = %v", err)
	}
}

func TestQualifiedAuthorizationObject(t *testing.T) {
	backing := Application{ID: "app", ClientID: "app-client", Name: "App"}
	cases := []struct {
		name     string
		object   authorizationAdoptionObject
		document map[string]any
		want     bool
	}{
		{"scope", authorizationAdoptionObject{kind: "scope", name: "read", id: "s"}, map[string]any{"id": "s", "name": "read", "displayName": "Read"}, true},
		{"scope extra", authorizationAdoptionObject{kind: "scope", name: "read", id: "s"}, map[string]any{"id": "s", "name": "read", "iconUri": "x"}, false},
		{"renamed", authorizationAdoptionObject{kind: "scope", name: "read", id: "s"}, map[string]any{"id": "s", "name": "write"}, false},
		{"resource", authorizationAdoptionObject{kind: "resource", name: "doc", id: "r"}, map[string]any{"_id": "r", "name": "doc", "owner": map[string]any{"id": "app", "name": "app-client"}, "ownerManagedAccess": false, "attributes": map[string]any{}, "resourceServerId": "app"}, true},
		{"resource named owner", authorizationAdoptionObject{kind: "resource", name: "doc", id: "r"}, map[string]any{"_id": "r", "name": "doc", "owner": map[string]any{"id": "app", "name": "App"}}, true},
		{"resource bare owner", authorizationAdoptionObject{kind: "resource", name: "doc", id: "r"}, map[string]any{"_id": "r", "name": "doc", "owner": map[string]any{"id": "app"}}, true},
		{"resource null owner", authorizationAdoptionObject{kind: "resource", name: "doc", id: "r"}, map[string]any{"_id": "r", "name": "doc", "owner": nil}, true},
		{"resource foreign owner", authorizationAdoptionObject{kind: "resource", name: "doc", id: "r"}, map[string]any{"_id": "r", "name": "doc", "owner": map[string]any{"id": "user"}}, false},
		{"resource owner name", authorizationAdoptionObject{kind: "resource", name: "doc", id: "r"}, map[string]any{"_id": "r", "name": "doc", "owner": map[string]any{"id": "app", "name": "x"}}, false},
		{"resource uma", authorizationAdoptionObject{kind: "resource", name: "doc", id: "r"}, map[string]any{"_id": "r", "name": "doc", "ownerManagedAccess": true}, false},
		{"resource other server", authorizationAdoptionObject{kind: "resource", name: "doc", id: "r"}, map[string]any{"_id": "r", "name": "doc", "resourceServerId": "x"}, false},
		{"resource attributes", authorizationAdoptionObject{kind: "resource", name: "doc", id: "r"}, map[string]any{"_id": "r", "name": "doc", "attributes": map[string]any{"k": "v"}}, false},
		{"policy", authorizationAdoptionObject{kind: "policy", name: "p", id: "p"}, map[string]any{"id": "p", "name": "p", "logic": "POSITIVE", "decisionStrategy": "UNANIMOUS", "description": "", "config": nil}, true},
		{"policy negative", authorizationAdoptionObject{kind: "policy", name: "p", id: "p"}, map[string]any{"id": "p", "name": "p", "logic": "NEGATIVE"}, false},
		{"policy consensus", authorizationAdoptionObject{kind: "policy", name: "p", id: "p"}, map[string]any{"id": "p", "name": "p", "decisionStrategy": "CONSENSUS"}, false},
		{"policy described", authorizationAdoptionObject{kind: "policy", name: "p", id: "p"}, map[string]any{"id": "p", "name": "p", "description": "text"}, false},
		{"permission", authorizationAdoptionObject{kind: "permission", name: "can", id: "c"}, map[string]any{"id": "c", "name": "can", "decisionStrategy": "AFFIRMATIVE", "resourceType": nil, "scopes": []any{"s"}}, true},
		{"permission typed", authorizationAdoptionObject{kind: "permission", name: "can", id: "c"}, map[string]any{"id": "c", "name": "can", "resourceType": "urn:x"}, false},
	}
	for _, c := range cases {
		if got := qualifiedAuthorizationObject(c.document, c.object, backing); got != c.want {
			t.Fatalf("%s = %v", c.name, got)
		}
	}
	if qualifiedAuthorizationResourceOwner(map[string]any{"id": "app", "name": "", "x": 1}, Application{ID: "app"}) {
		t.Fatal("three-field owner")
	}
}

func TestAuthorizationAdoptionSnapshotSemantics(t *testing.T) {
	base := func() *AuthorizationAdoptionSnapshot {
		return &AuthorizationAdoptionSnapshot{
			Client:   &ClientOwnershipSnapshot{document: map[string]any{"id": "app"}},
			Graph:    InventoryAuthorizationGraph{Scopes: []InventoryAuthorizationScope{{ID: "a", Name: "a"}, {ID: "b", Name: "b"}}},
			Selected: AuthorizationManagedObjects{ResourceServerID: "app"}, RealmID: "realm", ApplicationUID: "uid",
			documents: map[string]map[string]any{"a": {"id": "a"}},
		}
	}
	a, b := base(), base()
	b.Graph.Scopes = []InventoryAuthorizationScope{b.Graph.Scopes[1], b.Graph.Scopes[0]}
	if !a.SameSemantics(b) || a.SameSemantics(nil) {
		t.Fatal("graph order is not semantic")
	}
	b.RealmID = "other"
	if a.SameSemantics(b) {
		t.Fatal("realm is semantic")
	}
	b = base()
	b.documents["a"]["name"] = "renamed"
	if a.SameSemantics(b) {
		t.Fatal("selected documents are semantic")
	}
}
