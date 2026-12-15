package applications

import (
	"context"
	"testing"

	"github.com/Alien6-Studio/hankoshell-operator/internal/iamcontract"
	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
)

func TestProtocolMapperObservation(t *testing.T) {
	d := NewKeycloakDriver(nil)
	p := testApplicationPlan(t, Intent{Protocol: "oidc", Pattern: "web", RedirectURIs: []string{"https://portal.test/cb"}}, ResolvedReferences{}, iamcontract.Preconditions{})
	mappers := []keycloak.ProtocolMapper{
		{ID: "m2", Name: "tenant", Protocol: "openid-connect", ProtocolMapper: "oidc-hardcoded-claim-mapper",
			Config: map[string]string{OwnerAttribute: "uid", claimValueKey: "acme", "client.secret": "x"}},
		{ID: "m1", Name: "opaque", Protocol: "openid-connect", ProtocolMapper: "script-mapper", Config: map[string]string{"script": "x"}},
	}
	o := observedApplication{Complete: true, Adopted: true}
	if err := d.observeMappers(context.Background(), p, &o, mappers); err != nil {
		t.Fatal(err)
	}
	if o.Complete || len(o.Mappers) != 2 || o.Mappers[0].Name != "opaque" {
		t.Fatalf("observed = %+v", o)
	}
	if o.Mappers[0].Config != nil && len(o.Mappers[0].Config) != 0 {
		t.Fatalf("opaque config kept: %v", o.Mappers[0].Config)
	}
	owned := o.Mappers[1]
	if owned.ID != "" || owned.Config[OwnerAttribute] != "owned" || owned.Config[claimValueKey] != "<different-from-intent>" || owned.Config["client.secret"] != "" {
		t.Fatalf("owned mapper = %+v", owned)
	}
}
