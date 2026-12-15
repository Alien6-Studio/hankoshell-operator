package controller

import (
	"slices"
	"testing"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/adoption"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func desiredFindings(item *adoptionInventoryItem) []string {
	codes := []string{}
	for _, finding := range item.observation.Findings {
		codes = append(codes, finding.Code)
	}
	return codes
}

func desiredFields(facts []adoption.Fact) map[string]adoption.Fact {
	fields := map[string]adoption.Fact{}
	for _, fact := range facts {
		fields[fact.Domain+"/"+fact.Object+"/"+fact.Field] = fact
	}
	return fields
}

func TestDesiredApplicationFactsAndExclusions(t *testing.T) {
	value := "fixed"
	item := newInventoryItem("client", "realm", "client-uuid", "app")
	item.observation.Facts = append(item.observation.Facts,
		inventoryFact("client-role", "role-1", "editor", "description", textValue("Old")),
		inventoryFact(adoptionDomainProtocolMapper, "mapper-1", "kc-tenant", "claim", textValue("tenant")))
	app := &api.HankoApplication{Spec: api.HankoApplicationSpec{
		RealmRef: "realm", ClientID: "app", Type: "web", Mode: ModeObserve,
		RedirectURIs:             []string{"https://app.example.test/cb"},
		ServiceAccountRealmRoles: []string{"admin"},
		IdentityMappings:         []api.ApplicationIdentityMapping{{Name: "upstream"}},
		SecretRotationPolicy:     &api.SecretRotationPolicy{Enabled: true},
		ClientSecretProjections:  []api.ApplicationSecretProjection{{}},
		RuntimeBindings:          []api.ApplicationRuntimeBinding{{}},
		Attributes:               map[string]string{keycloakAttrPKCEMethod: "S256", "custom": "x"},
		Roles:                    []api.ApplicationRole{{Name: "editor", Description: "Edits"}, {Name: "viewer", Description: "Views"}},
		TokenClaims:              []api.ApplicationTokenClaim{{Name: "tenant", KeycloakName: "kc-tenant", Claim: "tenant", Value: &value}, {Name: "email", Claim: "email", UserAttribute: "email"}},
	}}
	facts := desiredFields(desiredInventoryFacts(item, app))
	if facts["client-role/editor/description"].Identity != "role-1" || facts["client-role/viewer/description"].Identity != "" {
		t.Fatalf("client role facts = %+v", facts)
	}
	if rotation, bindings := facts["client/app/credentialRotation"].Value.Flag, facts["client/app/runtimeBindings"].Value.Flag; rotation == nil || !*rotation || bindings == nil || !*bindings {
		t.Fatalf("excluded intents not recorded: %+v", facts)
	}
	if got := facts["client/app/attributes"].Value.Set; !slices.Equal(got, []string{keycloakAttrPKCEMethod + "=S256"}) {
		t.Fatalf("attributes = %v", got)
	}
	mapperIdentity := ""
	for _, fact := range facts {
		if fact.Domain == adoptionDomainProtocolMapper && fact.Object == "kc-tenant" {
			mapperIdentity = fact.Identity
		}
	}
	if mapperIdentity != "mapper-1" {
		t.Fatalf("mapper identity = %q", mapperIdentity)
	}
	findings := desiredFindings(item)
	for _, code := range []string{"service_account_realm_roles_excluded", "identity_mapping_selection_deferred", "credential_rotation_excluded", "credential_projection_excluded", "runtime_binding_change_deferred", "desired_metadata_unqualified", "claim_value_excluded"} {
		if !slices.Contains(findings, code) {
			t.Errorf("finding %s missing from %v", code, findings)
		}
	}
}

func TestDesiredFactsForOtherKinds(t *testing.T) {
	for _, tc := range []struct {
		name    string
		object  client.Object
		fields  []string
		finding string
	}{
		{"federated service account", &api.HankoServiceAccount{Spec: api.HankoServiceAccountSpec{RealmRef: "realm", ClientID: "svc", Scopes: []string{"read"},
			Authentication:       &api.ServiceAccountAuthentication{Mode: "Kubernetes", Kubernetes: &api.KubernetesServiceAccountAuthentication{Workload: api.KubernetesWorkloadBinding{ApplicationRuntimeWorkload: api.ApplicationRuntimeWorkload{Namespace: "apps", ServiceAccountRef: "worker"}}}},
			SecretRotationPolicy: &api.SecretRotationPolicy{Enabled: true}}}, []string{"federatedSubject", "clientAuthenticatorType", "credentialRotation"}, "credential_rotation_excluded"},
		{"role with attributes", &api.HankoRole{Spec: api.HankoRoleSpec{RealmRef: "realm", Name: "reader", Attributes: map[string][]string{"k": {"v"}}}}, []string{"description", "composites"}, "desired_role_attributes_unqualified"},
		{"resource server", &api.HankoResourceServer{Spec: api.HankoResourceServerSpec{RealmRef: "realm", Audience: "https://api.example.test",
			Scopes: []api.AuthorizationScope{{Name: "read"}}, Resources: []api.AuthorizationResource{{Name: "docs"}}, Permissions: []api.AuthorizationPermission{{Name: "read-docs"}}}},
			[]string{"scopes", "resources", "policies"}, "aggregate_acquisition_deferred"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			item := newInventoryItem("kind", "realm", "id", "object")
			facts := desiredFields(desiredInventoryFacts(item, tc.object))
			for _, field := range tc.fields {
				if _, ok := facts["kind/object/"+field]; !ok {
					t.Errorf("field %s missing from %v", field, facts)
				}
			}
			if !slices.Contains(desiredFindings(item), tc.finding) {
				t.Errorf("finding %s missing from %v", tc.finding, desiredFindings(item))
			}
		})
	}
	resourceServer := &api.HankoResourceServer{Spec: api.HankoResourceServerSpec{Scopes: []api.AuthorizationScope{{Name: "read"}}, Resources: []api.AuthorizationResource{{Name: "docs"}}, Permissions: []api.AuthorizationPermission{{Name: "read-docs"}}}}
	facts := desiredFields(desiredInventoryFacts(newInventoryItem("rs", "realm", "id", "api"), resourceServer))
	if !slices.Equal(facts["rs/api/scopes"].Value.Set, []string{"read"}) || !slices.Equal(facts["rs/api/resources"].Value.Set, []string{"docs"}) || !slices.Equal(facts["rs/api/policies"].Value.Set, []string{"read-docs"}) {
		t.Fatalf("resource server names = %+v", facts)
	}
}
