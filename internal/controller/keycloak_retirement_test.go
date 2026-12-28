//go:build keycloak_integration

package controller_test

import (
	"net/http"
	"slices"
	"testing"

	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
)

// TestRealKeycloakRetirementAndLanguages checks the answers that decide whether
// an object is still used, and the settings Keycloak stores for languages.
func TestRealKeycloakRetirementAndLanguages(t *testing.T) {
	f := newKeycloakFixture(t)
	ctx := t.Context()
	const realm = "/admin/realms/managed"
	f.requireNoError(f.kc.EnsureRealmRole(ctx, "managed", "LEFTOVER", "leftover"))
	var role keycloak.RealmRole
	f.admin(http.MethodGet, realm+"/roles/LEFTOVER", nil, &role)
	f.admin(http.MethodPost, realm+"/groups", map[string]any{"name": "leftover"}, nil)
	var parent, child keycloak.Group
	f.admin(http.MethodGet, realm+"/group-by-path/leftover", nil, &parent)
	f.admin(http.MethodPost, realm+"/groups/"+parent.ID+"/children", map[string]any{"name": "team"}, nil)
	f.admin(http.MethodGet, realm+"/group-by-path/leftover/team", nil, &child)
	f.admin(http.MethodPost, realm+"/groups/"+child.ID+"/role-mappings/realm", []keycloak.RealmRole{role}, nil)

	children, _, err := f.kc.GroupChildren(ctx, "managed", parent.ID)
	f.requireNoError(err)
	granting, _, err := f.kc.RealmRoleGroups(ctx, "managed", "LEFTOVER")
	f.requireNoError(err)
	if want := []string{"/leftover/team"}; !slices.Equal(children, want) || !slices.Equal(granting, want) {
		t.Fatalf("children %v, granting groups %v, want %v", children, granting, want)
	}
	f.requireNoError(f.kc.RemoveRealmRoleFromGroup(ctx, "managed", child.ID, role))
	if granting, _, err = f.kc.RealmRoleGroups(ctx, "managed", "LEFTOVER"); err != nil || len(granting) != 0 {
		t.Fatalf("the role is still granted: %v, %v", granting, err)
	}
	f.admin(http.MethodGet, realm+"/roles/LEFTOVER", nil, &role)
	f.admin(http.MethodGet, realm+"/groups/"+child.ID, nil, &child)

	for _, alias := range []string{"linked", "unlinked"} {
		f.admin(http.MethodPost, realm+"/identity-provider/instances", map[string]any{
			"alias": alias, "providerId": "oidc", "enabled": true,
			"config": map[string]string{"clientId": "broker", "authorizationUrl": "https://idp.test/auth", "tokenUrl": "https://idp.test/token"},
		}, nil)
	}
	f.admin(http.MethodPost, realm+"/users", map[string]any{"username": "linked-user", "enabled": true}, nil)
	var users []struct{ ID string }
	f.admin(http.MethodGet, realm+"/users?username=linked-user&exact=true", nil, &users)
	f.admin(http.MethodPost, realm+"/users/"+users[0].ID+"/federated-identity/linked", map[string]string{"userId": "remote", "userName": "remote"}, nil)
	for alias, want := range map[string]int{"linked": 1, "unlinked": 0} {
		if holders, err := f.kc.CountIdentityProviderUsers(ctx, "managed", alias); err != nil || holders.Count != want {
			t.Fatalf("%s: %+v, %v, want %d", alias, holders, err, want)
		}
	}

	languages := &keycloak.Localization{Enabled: true, SupportedLocales: []string{"en", "fr"}, DefaultLocale: "fr"}
	f.requireNoError(f.kc.UpdateRealm(ctx, "managed", keycloak.RealmSpec{Enabled: true, Localization: languages}))
	f.requireNoError(f.kc.UpdateRealm(ctx, "managed", keycloak.RealmSpec{Enabled: true}))
	var stored struct {
		InternationalizationEnabled bool
		SupportedLocales            []string
		DefaultLocale               string
	}
	f.admin(http.MethodGet, realm, nil, &stored)
	slices.Sort(stored.SupportedLocales)
	if !stored.InternationalizationEnabled || stored.DefaultLocale != "fr" || !slices.Equal(stored.SupportedLocales, languages.SupportedLocales) {
		t.Fatalf("stored languages: %+v", stored)
	}
}
