package keycloak

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/Alien6-Studio/hankoshell-operator/internal/adoption"
)

const bdRealmPath = "/admin/realms/acme"

func bdClient(t *testing.T, id, clientID string, attributes map[string]string) map[string]routeReply {
	t.Helper()
	app, err := json.Marshal(Application{ID: id, ClientID: clientID, Protocol: openIDConnectProtocol, Enabled: true,
		ServiceAccountsEnabled: true, Attributes: attributes})
	if err != nil {
		t.Fatal(err)
	}
	return map[string]routeReply{
		"GET " + bdRealmPath + "/clients?clientId=" + url.QueryEscape(clientID): {body: `[{"id":"` + id + `","clientId":"` + clientID + `"}]`},
		"GET " + bdRealmPath + "/clients/" + id:                                 {body: string(app)},
	}
}

func bdAuthority(id, userID, roles, groups string) map[string]routeReply {
	return map[string]routeReply{
		"GET " + bdRealmPath + "/clients/" + id + "/service-account-user":                              {body: `{"id":"` + userID + `","enabled":true}`},
		"GET " + bdRealmPath + "/users/" + userID + "/role-mappings/realm/composite":                   {body: roles},
		"GET " + bdRealmPath + "/users/" + userID + "/groups?first=0&max=129&briefRepresentation=true": {body: groups},
	}
}

func bdRoutes(t *testing.T) map[string]routeReply {
	t.Helper()
	capability, _ := json.Marshal(BoundedDelegationCapability{Contract: "bounded-delegation/software-v1", ExtensionVersion: "0.1.0",
		KeycloakVersion: "26.7.5", Experimental: true, Enabled: true, MaxDepth: 4, MaxTTLSeconds: 600})
	routes := map[string]routeReply{
		"GET /realms/acme/bounded-delegation":  {body: string(capability)},
		"GET " + bdRealmPath:                   {body: `{"id":"realm-id","enabled":true,"accessTokenLifespan":600}`},
		"GET " + bdRealmPath + "/roles/reader": {body: `{"id":"role-reader","name":"reader"}`},
	}
	for _, part := range []map[string]routeReply{
		bdClient(t, "api-id", "api", map[string]string{adoption.ApplicationOwnerKey: "aud-uid"}),
		bdClient(t, "agent-id", "agent", map[string]string{adoption.ApplicationOwnerKey: "agent-uid"}),
		bdClient(t, "svc-id", "svc", map[string]string{adoption.ClientOwnerKindKey: "HankoServiceAccount", adoption.ClientOwnerUIDKey: "svc-uid"}),
		bdAuthority("agent-id", "u-agent", `[{"id":"role-reader","name":"reader"}]`, `[]`),
		bdAuthority("svc-id", "u-svc", `[{"id":"role-reader","name":"reader"}]`, `[{"id":"g1"},{"id":"g1"}]`),
	} {
		for key, reply := range part {
			routes[key] = reply
		}
	}
	return routes
}

func bdModel() AuthorizationModel {
	return AuthorizationModel{OwnerUID: "owner-uid", Realm: "acme", ApplicationRef: "api",
		Permissions: []AuthorizationPermission{{Name: "read-docs", Resources: []string{"docs"}, Scopes: []string{"read"}}}}
}

func bdPermission() BoundedDelegationPermission {
	return BoundedDelegationPermission{Name: "delegate",
		Actor:     BoundedDelegationIdentity{Kind: "application", ClientID: "agent", UID: "agent-uid"},
		Subject:   BoundedDelegationIdentity{Kind: "service_account", ClientID: "svc", UID: "svc-uid"},
		Resources: []string{"docs"}, Scopes: []string{"read", "read"},
		Principals: []BoundedDelegationPrincipal{{Kind: "realm_role", Ref: "reader"}}, MaxDepth: 1, MaxTTLSeconds: 300}
}

func bdOrdinary() map[string][]BoundedDelegationPrincipal {
	return map[string][]BoundedDelegationPrincipal{"read-docs": {{Kind: "realm_role", Ref: "reader"}}}
}

func TestPrepareBoundedDelegationProvesBothIdentities(t *testing.T) {
	_, client := newRouteFake(t, bdRoutes(t))
	prepared, err := client.PrepareBoundedDelegation(context.Background(), bdModel(), "aud-uid", []BoundedDelegationPermission{bdPermission()}, bdOrdinary())
	if err != nil {
		t.Fatal(err)
	}
	document := prepared.Document
	if document.Version != 1 || document.Phase != "Prepared" || document.RealmID != "realm-id" || document.Audience.ID != "api-id" || len(document.Grants) != 1 {
		t.Fatalf("document = %+v", document)
	}
	grant := document.Grants[0]
	if grant.Actor.ID != "agent-id" || grant.Subject.Attribute != adoption.ClientOwnerUIDKey || !slices.Equal(grant.Authority.Permissions["docs"], []string{"read"}) ||
		len(grant.Conditions) != 1 || grant.Conditions[0].ID != "role-reader" {
		t.Fatalf("grant = %+v", grant)
	}
	if !strings.HasPrefix(prepared.Runtime, "sha256:") {
		t.Fatalf("runtime = %q", prepared.Runtime)
	}
}

func TestPrepareBoundedDelegationRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(map[string]routeReply, *AuthorizationModel, *[]BoundedDelegationPermission, map[string][]BoundedDelegationPrincipal)
		want   error
	}{
		{"capability absent", func(r map[string]routeReply, _ *AuthorizationModel, _ *[]BoundedDelegationPermission, _ map[string][]BoundedDelegationPrincipal) {
			delete(r, "GET /realms/acme/bounded-delegation")
		}, ErrBoundedDelegationUnsupported},
		{"disabled realm", func(r map[string]routeReply, _ *AuthorizationModel, _ *[]BoundedDelegationPermission, _ map[string][]BoundedDelegationPrincipal) {
			r["GET "+bdRealmPath] = routeReply{body: `{"id":"realm-id","enabled":false,"accessTokenLifespan":600}`}
		}, ErrBoundedDelegationUnsupported},
		{"no permissions", func(_ map[string]routeReply, _ *AuthorizationModel, p *[]BoundedDelegationPermission, _ map[string][]BoundedDelegationPrincipal) {
			*p = nil
		}, ErrBoundedDelegationUnsupported},
		{"foreign audience", func(_ map[string]routeReply, m *AuthorizationModel, _ *[]BoundedDelegationPermission, _ map[string][]BoundedDelegationPrincipal) {
			m.ApplicationRef = "agent"
		}, ErrAuthorizationOwnershipConflict},
		{"mixed task modes", func(_ map[string]routeReply, _ *AuthorizationModel, p *[]BoundedDelegationPermission, _ map[string][]BoundedDelegationPrincipal) {
			other := bdPermission()
			other.TaskAuthorization = "required"
			*p = append(*p, other)
		}, ErrBoundedDelegationUnsupported},
		{"unsupported ordinary principal", func(_ map[string]routeReply, _ *AuthorizationModel, _ *[]BoundedDelegationPermission, o map[string][]BoundedDelegationPrincipal) {
			o["read-docs"] = []BoundedDelegationPrincipal{{Kind: "user"}}
		}, ErrBoundedDelegationUnsupported},
		{"invalid permission", func(_ map[string]routeReply, _ *AuthorizationModel, p *[]BoundedDelegationPermission, _ map[string][]BoundedDelegationPrincipal) {
			(*p)[0].MaxTTLSeconds = 0
		}, ErrBoundedDelegationUnsupported},
		{"actor is audience", func(_ map[string]routeReply, _ *AuthorizationModel, p *[]BoundedDelegationPermission, _ map[string][]BoundedDelegationPrincipal) {
			(*p)[0].Actor = BoundedDelegationIdentity{Kind: "application", ClientID: "api", UID: "aud-uid"}
		}, nil},
		{"duplicate pair", func(_ map[string]routeReply, _ *AuthorizationModel, p *[]BoundedDelegationPermission, _ map[string][]BoundedDelegationPrincipal) {
			other := bdPermission()
			other.Name = "again"
			*p = append(*p, other)
		}, ErrBoundedDelegationUnsupported},
		{"subject lacks ordinary grant", func(r map[string]routeReply, _ *AuthorizationModel, _ *[]BoundedDelegationPermission, _ map[string][]BoundedDelegationPrincipal) {
			r["GET "+bdRealmPath+"/users/u-svc/role-mappings/realm/composite"] = routeReply{body: `[]`}
			r["GET "+bdRealmPath+"/users/u-svc/groups?first=0&max=129&briefRepresentation=true"] = routeReply{body: `[]`}
		}, ErrBoundedDelegationUnsupported},
		{"unknown scope", func(_ map[string]routeReply, _ *AuthorizationModel, p *[]BoundedDelegationPermission, _ map[string][]BoundedDelegationPrincipal) {
			(*p)[0].Scopes = []string{"write"}
		}, ErrBoundedDelegationUnsupported},
		{"unreadable role closure", func(r map[string]routeReply, _ *AuthorizationModel, _ *[]BoundedDelegationPermission, _ map[string][]BoundedDelegationPrincipal) {
			r["GET "+bdRealmPath+"/roles/reader"] = routeReply{body: `{"id":"role-reader","name":"reader","composite":true}`}
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			routes, model, permissions, ordinary := bdRoutes(t), bdModel(), []BoundedDelegationPermission{bdPermission()}, bdOrdinary()
			tc.mutate(routes, &model, &permissions, ordinary)
			_, client := newRouteFake(t, routes)
			_, err := client.PrepareBoundedDelegation(context.Background(), model, "aud-uid", permissions, ordinary)
			if err == nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestBoundedDelegationMemberRefusals(t *testing.T) {
	base := map[string]string{adoption.ApplicationOwnerKey: "agent-uid"}
	for _, tc := range []struct {
		name     string
		identity BoundedDelegationIdentity
		app      func(*Application)
		want     error
	}{
		{"public client", BoundedDelegationIdentity{"application", "agent", "agent-uid"}, func(a *Application) { a.PublicClient = true }, ErrBoundedDelegationUnsupported},
		{"adopted client", BoundedDelegationIdentity{"application", "agent", "agent-uid"}, func(a *Application) { a.Attributes = map[string]string{adoption.ReceiptKey: "r"} }, ErrBoundedDelegationUnsupported},
		{"missing uid", BoundedDelegationIdentity{"application", "agent", ""}, func(*Application) {}, ErrBoundedDelegationUnsupported},
		{"foreign application", BoundedDelegationIdentity{"application", "agent", "other"}, func(*Application) {}, ErrAuthorizationOwnershipConflict},
		{"foreign service account", BoundedDelegationIdentity{"service_account", "agent", "agent-uid"}, func(*Application) {}, ErrAuthorizationOwnershipConflict},
		{"unknown kind", BoundedDelegationIdentity{"user", "agent", "agent-uid"}, func(*Application) {}, ErrBoundedDelegationUnsupported},
		{"absent client", BoundedDelegationIdentity{"application", "ghost", "agent-uid"}, func(*Application) {}, ErrBoundedDelegationUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := Application{ID: "agent-id", ClientID: "agent", Protocol: openIDConnectProtocol, Enabled: true, ServiceAccountsEnabled: true, Attributes: base}
			tc.app(&app)
			raw, _ := json.Marshal(app)
			_, client := newRouteFake(t, map[string]routeReply{
				"GET " + bdRealmPath + "/clients?clientId=agent": {body: `[{"id":"agent-id","clientId":"agent"}]`},
				"GET " + bdRealmPath + "/clients?clientId=ghost": {body: `[]`},
				"GET " + bdRealmPath + "/clients/agent-id":       {body: string(raw)},
			})
			if _, err := client.boundedDelegationMember(context.Background(), "acme", tc.identity, false); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestBoundedSoftwareAuthorityRefusals(t *testing.T) {
	member := boundedDelegationMember{binding: BoundedDelegationBinding{ID: "agent-id"}}
	userKey := "GET " + bdRealmPath + "/clients/agent-id/service-account-user"
	rolesKey := "GET " + bdRealmPath + "/users/u-agent/role-mappings/realm/composite"
	groupsKey := "GET " + bdRealmPath + "/users/u-agent/groups?first=0&max=129&briefRepresentation=true"
	tooManyGroups := strings.Repeat(`{"id":"g"},`, 129)
	for _, tc := range []struct {
		name, key, body string
		want            error
	}{
		{"disabled user", userKey, `{"id":"u-agent","enabled":false}`, ErrBoundedDelegationUnsupported},
		{"unreadable user", userKey, ``, nil},
		{"anonymous role", rolesKey, `[{"id":"","name":"reader"}]`, ErrBoundedDelegationUnsupported},
		{"unreadable roles", rolesKey, `{`, nil},
		{"anonymous group", groupsKey, `[{"id":""}]`, ErrBoundedDelegationUnsupported},
		{"too many groups", groupsKey, "[" + strings.TrimSuffix(tooManyGroups, ",") + "]", ErrAuthorizationReadLimit},
		{"unreadable groups", groupsKey, `{`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			routes := bdAuthority("agent-id", "u-agent", `[{"id":"r","name":"reader"}]`, `[]`)
			routes[tc.key] = routeReply{body: tc.body}
			_, client := newRouteFake(t, routes)
			_, err := client.boundedSoftwareAuthority(context.Background(), "acme", member)
			if err == nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestBoundedPrincipalConditions(t *testing.T) {
	groupPath := "GET " + bdRealmPath + "/groups/g1"
	_, client := newRouteFake(t, map[string]routeReply{
		"GET " + bdRealmPath + "/roles/reader": {body: `{"id":"role-reader","name":"reader"}`},
		"GET " + bdRealmPath + "/roles/empty":  {body: `{"name":"empty"}`},
		groupPath:                              {body: `{"id":"g1","attributes":{"hanko.sh/organization-uid":["org-uid"]}}`},
	})
	ctx := context.Background()
	org := BoundedDelegationBinding{ID: "g1", Attribute: "hanko.sh/organization-uid", Value: "org-uid"}
	conditions, err := client.boundedDelegationConditions(ctx, "acme", []BoundedDelegationPrincipal{
		{Kind: "realm_role", Ref: "reader"}, {Kind: "organization", Groups: []BoundedDelegationBinding{org}}})
	if err != nil || len(conditions) != 2 || conditions[0].Kind != "group" || conditions[1].ID != "role-reader" {
		t.Fatalf("conditions = %+v, %v", conditions, err)
	}
	for name, principals := range map[string][]BoundedDelegationPrincipal{
		"none":           nil,
		"empty org":      {{Kind: "organization"}},
		"anonymous role": {{Kind: "realm_role", Ref: "empty"}},
		"missing role":   {{Kind: "realm_role", Ref: "ghost"}},
		"foreign client": {{Kind: "application", Ref: "ghost", UID: "x"}},
		"unknown":        {{Kind: "user"}},
		"too many":       make([]BoundedDelegationPrincipal, 129),
	} {
		if _, err := client.boundedDelegationConditions(ctx, "acme", principals); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, binding := range map[string]BoundedDelegationBinding{
		"wrong attribute": {ID: "g1", Attribute: "other", Value: "org-uid"},
		"empty value":     {ID: "g1", Attribute: org.Attribute},
		"other value":     {ID: "g1", Attribute: org.Attribute, Value: "other"},
	} {
		if _, err := client.organizationGroupConditions(ctx, "acme", []BoundedDelegationBinding{binding}); !errors.Is(err, ErrAuthorizationOwnershipConflict) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if _, err := client.organizationGroupConditions(ctx, "acme", []BoundedDelegationBinding{{ID: "g2", Attribute: org.Attribute, Value: "v"}}); err == nil {
		t.Fatal("unreadable group accepted")
	}
}

func TestBoundedDelegationPureHelpers(t *testing.T) {
	excess := BoundedDelegationExcessError{Permission: "p"}
	if !errors.Is(excess, ErrBoundedDelegationUnsupported) || excess.Error() == "" {
		t.Fatal("excess error must unwrap to the unsupported profile")
	}
	realm := boundedDelegationRealm{ID: "r", Enabled: true, AccessTokenLifespan: 300}
	one := []BoundedDelegationPermission{bdPermission()}
	if !validBoundedPreparation(bdModel(), realm, one) || validBoundedPreparation(AuthorizationModel{}, realm, one) ||
		validBoundedPreparation(bdModel(), realm, make([]BoundedDelegationPermission, 129)) {
		t.Fatal("preparation validation")
	}
	if !validBoundedPermission(bdPermission(), 300) {
		t.Fatal("valid permission refused")
	}
	for name, mutate := range map[string]func(*BoundedDelegationPermission){
		"no name":        func(p *BoundedDelegationPermission) { p.Name = "" },
		"self":           func(p *BoundedDelegationPermission) { p.Subject = p.Actor },
		"no resources":   func(p *BoundedDelegationPermission) { p.Resources = nil },
		"no scopes":      func(p *BoundedDelegationPermission) { p.Scopes = nil },
		"task deep":      func(p *BoundedDelegationPermission) { p.TaskAuthorization, p.MaxDepth = "required", 2 },
		"task unknown":   func(p *BoundedDelegationPermission) { p.TaskAuthorization = "optional" },
		"depth zero":     func(p *BoundedDelegationPermission) { p.MaxDepth = 0 },
		"depth five":     func(p *BoundedDelegationPermission) { p.MaxDepth = 5 },
		"ttl over realm": func(p *BoundedDelegationPermission) { p.MaxTTLSeconds = 301 },
		"ttl over cap":   func(p *BoundedDelegationPermission) { p.MaxTTLSeconds = 601 },
	} {
		permission := bdPermission()
		mutate(&permission)
		if validBoundedPermission(permission, 300) {
			t.Errorf("%s: accepted", name)
		}
	}
	pair := BoundedDelegationGrant{Actor: BoundedDelegationBinding{ID: "a"}, Subject: BoundedDelegationBinding{ID: "s"}}
	if uniqueBoundedPairs([]BoundedDelegationGrant{pair}) != nil || !errors.Is(uniqueBoundedPairs([]BoundedDelegationGrant{pair, pair}), ErrBoundedDelegationUnsupported) {
		t.Fatal("pair uniqueness")
	}
	member := boundedDelegationMember{binding: BoundedDelegationBinding{ID: "c"}, roles: []string{"r"}, groups: []string{"g"}}
	for _, condition := range []BoundedDelegationCondition{{Kind: "client", ID: "c"}, {Kind: "role", ID: "r"}, {Kind: "group", ID: "g"}} {
		if !boundedMemberMatches(member, []BoundedDelegationCondition{condition}) {
			t.Errorf("%+v did not match", condition)
		}
	}
	if boundedMemberMatches(member, []BoundedDelegationCondition{{Kind: "group", ID: "c"}}) {
		t.Fatal("kind confusion matched")
	}
	model := AuthorizationModel{Permissions: []AuthorizationPermission{{Name: "any", Scopes: []string{"read"}}}}
	conditions := map[string][]BoundedDelegationCondition{"any": {{Kind: "role", ID: "r"}}}
	if !boundedMemberGranted(model, conditions, member, "docs", "read") || boundedMemberGranted(model, conditions, member, "docs", "write") {
		t.Fatal("resource-less permission must cover every resource for its scopes only")
	}
	var excessErr BoundedDelegationExcessError
	if _, err := boundedGrantedPermissions(model, conditions, member, boundedDelegationMember{}, bdPermission()); !errors.As(err, &excessErr) || excessErr.Scope != "read" {
		t.Fatalf("err = %v", err)
	}
	if got := boundedDelegationStrings([]string{"b", "a", "b"}); !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("strings = %v", got)
	}
	snapshots := boundedMemberSnapshots(map[BoundedDelegationIdentity]boundedDelegationMember{
		{Kind: "b"}: {identity: BoundedDelegationIdentity{Kind: "b"}}, {Kind: "a"}: {identity: BoundedDelegationIdentity{Kind: "a"}}})
	first, _ := json.Marshal(snapshots[0])
	if len(snapshots) != 2 || !strings.Contains(string(first), `"Kind":"a"`) {
		t.Fatalf("snapshots = %s", first)
	}
	groups := url.Values{"first": {"0"}, "max": {"129"}, "briefRepresentation": {"true"}}
	if validateBoundedIdentityQuery(groups, true) != nil || validateBoundedIdentityQuery(url.Values{"first": {"0"}}, true) == nil ||
		validateBoundedIdentityQuery(groups, false) == nil || validateBoundedIdentityQuery(url.Values{}, false) != nil {
		t.Fatal("identity query validation")
	}
}
