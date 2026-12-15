package controller

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/adoption"
	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
)

// cleanupProvider answers GET reads by escaped path; unknown paths are 404 and
// paths mapped to "!" fail with a server error.
func cleanupProvider(t *testing.T, routes map[string]string) *keycloak.Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/realms/master/protocol/openid-connect/token" {
			_, _ = w.Write([]byte(`{"access_token":"token","expires_in":60}`))
			return
		}
		body, ok := routes[r.URL.EscapedPath()]
		switch {
		case !ok:
			http.NotFound(w, r)
		case body == "!":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			_, _ = w.Write([]byte(body))
		}
	}))
	t.Cleanup(server.Close)
	return keycloak.New(server.URL, "client", "secret", keycloak.WithInsecureHTTP())
}

const cleanupOrgPath = "/admin/realms/acme/organizations/org-1"

func cleanupOrganization() *api.HankoOrganization {
	org := &api.HankoOrganization{Spec: api.HankoOrganizationSpec{RealmRef: "acme", IdentityProvider: "corp"}}
	org.Name, org.Namespace, org.UID = "acme", "auth", "org-uid"
	org.Status.OrgID = "org-1"
	return org
}

func TestValidateAdoptedOrganizationLinks(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		members, links string
		conflict       bool
		fails          bool
	}{
		"declared link only": {members: `[]`, links: `[{"alias":"corp"}]`},
		"members present":    {members: `[{"id":"u"}]`, links: `[]`, conflict: true},
		"foreign link":       {members: `[]`, links: `[{"alias":"other"}]`, conflict: true},
		"unreadable members": {members: "!", links: `[]`, fails: true},
		"unreadable links":   {members: `[]`, links: "!", fails: true},
	} {
		kc := cleanupProvider(t, map[string]string{cleanupOrgPath + "/members": tc.members, cleanupOrgPath + "/identity-providers": tc.links})
		err := validateAdoptedOrganizationLinks(ctx, cleanupOrganization(), kc, "org-1")
		switch {
		case tc.conflict && !errors.Is(err, errOrganizationCleanupConflict):
			t.Errorf("%s: err = %v, want conflict", name, err)
		case tc.fails && (err == nil || errors.Is(err, errOrganizationCleanupConflict)):
			t.Errorf("%s: err = %v, want read failure", name, err)
		case !tc.conflict && !tc.fails && err != nil:
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestValidateAdoptedNativeOrganizationReceipts(t *testing.T) {
	ctx := context.Background()
	r := &HankoOrganizationReconciler{}
	if err := r.validateAdoptedNativeOrganization(ctx, cleanupOrganization(), cleanupProvider(t, nil), ""); err != nil {
		t.Fatalf("absent organization = %v", err)
	}
	if err := r.validateAdoptedNativeOrganization(ctx, cleanupOrganization(), cleanupProvider(t, map[string]string{cleanupOrgPath: "!"}), ""); err == nil {
		t.Fatal("unreadable organization accepted")
	}
	unmarked := cleanupProvider(t, map[string]string{cleanupOrgPath: `{"id":"org-1","alias":"acme"}`})
	if err := r.validateAdoptedNativeOrganization(ctx, cleanupOrganization(), unmarked, ""); err != nil {
		t.Fatalf("unmarked organization = %v", err)
	}
	if err := r.validateAdoptedNativeOrganization(ctx, cleanupOrganization(), unmarked, "receipt"); !errors.Is(err, errOrganizationCleanupConflict) {
		t.Fatalf("missing native receipt = %v", err)
	}
	ambiguous := cleanupProvider(t, map[string]string{cleanupOrgPath: `{"id":"org-1","alias":"acme","attributes":{"` + adoption.ReceiptKey + `":["a","b"]}}`})
	if err := r.validateAdoptedNativeOrganization(ctx, cleanupOrganization(), ambiguous, ""); !errors.Is(err, errOrganizationCleanupConflict) {
		t.Fatalf("ambiguous receipt = %v", err)
	}
}
