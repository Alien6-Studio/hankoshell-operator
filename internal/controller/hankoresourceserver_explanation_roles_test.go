package controller

import (
	"slices"
	"testing"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
)

func TestExplanationRoleDeclarationHelpers(t *testing.T) {
	declared := []string{}
	add := func(kind, ref, name, client string) { declared = append(declared, kind+"|"+ref+"|"+name+"|"+client) }
	realm := &api.HankoRealm{Spec: api.HankoRealmSpec{Roles: []api.RealmRole{{Name: "admin", Composites: []string{"reader"}}}}}
	addRealmRoleDeclarations(realm, add)
	refs := map[string]string{"reader": "reader-object"}
	org := &api.HankoOrganization{Spec: api.HankoOrganizationSpec{Roles: []string{"reader", "native"}, ClientRoles: []api.OrganizationClientRoles{{Client: "app", Roles: []string{"edit"}}}}}
	addOrganizationRoleDeclarations(org, refs, add)
	want := []string{"realm_role|admin|admin|", "realm_role|reader|reader|", "realm_role|reader-object|reader|", "realm_role|native|native|", "client_role|edit|edit|app"}
	if !slices.Equal(declared, want) {
		t.Fatalf("declared = %v", declared)
	}
}
