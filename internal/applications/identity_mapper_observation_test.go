package applications

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Alien6-Studio/hankoshell-operator/internal/iamcontract"
	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
)

func TestIdentityMapperObservationSanitizesAndFails(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/realms/master/protocol/openid-connect/token":
			_, _ = w.Write([]byte(`{"access_token":"token","expires_in":60}`))
		case "/admin/realms/resolved-realm/identity-provider/instances/corp/mappers":
			_, _ = w.Write([]byte(`[{"id":"m1","name":"email","identityProviderAlias":"corp","config":{"client.secret":"x","claim":"email"}},{"id":"m2","name":"other","identityProviderAlias":"corp"}]`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	d := NewKeycloakDriver(keycloak.New(server.URL, "client", "secret", keycloak.WithInsecureHTTP()))
	ctx := context.Background()
	p := testApplicationPlan(t, Intent{Protocol: "oidc", Pattern: "web", RedirectURIs: []string{"https://portal.test/cb"}},
		ResolvedReferences{IdentityMappers: []keycloak.IdentityProviderMapper{{Name: "email", IdentityProviderAlias: "corp"}}}, iamcontract.Preconditions{})
	o := observedApplication{Complete: true}
	if err := d.observeMappers(ctx, p, &o, nil); err != nil {
		t.Fatal(err)
	}
	if len(o.IdentityMappers) != 1 || o.IdentityMappers[0].ID != "" || o.Complete || o.IdentityMappers[0].Config["claim"] != "email" {
		t.Fatalf("observed = %+v", o)
	}
	p = testApplicationPlan(t, Intent{Protocol: "oidc", Pattern: "web", RedirectURIs: []string{"https://portal.test/cb"}},
		ResolvedReferences{IdentityMappers: []keycloak.IdentityProviderMapper{{Name: "email", IdentityProviderAlias: "absent"}}}, iamcontract.Preconditions{})
	if err := d.observeMappers(ctx, p, &observedApplication{}, nil); err == nil {
		t.Fatal("unreadable identity provider accepted")
	}
}
