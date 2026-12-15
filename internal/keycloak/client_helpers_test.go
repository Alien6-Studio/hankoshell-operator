package keycloak

import (
	"errors"
	"testing"
)

func TestMatchAdminSegment(t *testing.T) {
	cases := []struct {
		segment, actual string
		want            bool
	}{
		{"{id}", "abc", true},
		{"clients", "clients", true},
		{"clients", "roles", false},
		{"{id", "{id", true},
	}
	for _, tc := range cases {
		if got := matchAdminSegment(tc.segment, tc.actual); got != tc.want {
			t.Errorf("matchAdminSegment(%q, %q) = %v, want %v", tc.segment, tc.actual, got, tc.want)
		}
	}
}

func TestOwnershipMarkerHelpers(t *testing.T) {
	expected := map[string][]string{"owner": {"a"}}
	if anyMarkerPresent(map[string][]string{"other": {"a"}}, expected) {
		t.Fatal("unrelated attribute must not count as marker")
	}
	if !anyMarkerPresent(map[string][]string{"owner": {"b"}}, expected) {
		t.Fatal("marker key must be detected")
	}
	if allMarkersMatch(map[string][]string{"owner": {"b"}}, expected) {
		t.Fatal("different value must not match")
	}
	if !allMarkersMatch(map[string][]string{"owner": {"b", "a"}}, expected) {
		t.Fatal("value present among several must match")
	}
	if allMarkersMatch(nil, expected) {
		t.Fatal("missing key must not match")
	}
	if !OrganizationMatchesOwnership(&Organization{ID: "legacy"}, expected, "legacy") {
		t.Fatal("markerless organization with legacy id must match")
	}
	if OrganizationMatchesOwnership(&Organization{ID: "x", Attributes: map[string][]string{"owner": {"b"}}}, expected, "x") {
		t.Fatal("conflicting marker must not fall back to legacy id")
	}
	if GroupMatchesOwnership(nil, expected, "x") || !GroupMatchesOwnership(&Group{Attributes: map[string][]string{"owner": {"a"}}}, expected, "") {
		t.Fatal("group ownership mismatch")
	}
}

func TestHasAdoptionReceipt(t *testing.T) {
	if hasAdoptionReceipt(nil) || !hasAdoptionReceipt(map[string][]string{adoptionReceiptAttribute: nil}) {
		t.Fatal("receipt detection")
	}
}

func TestNextClientAttributes(t *testing.T) {
	payload := map[string]any{"attributes": map[string]any{hankoAppAttribute: "true", "custom": "drop"}}
	got := nextClientAttributes(payload, map[string]string{"extra": "1"})
	if got[hankoAppAttribute] != "true" || got["extra"] != "1" {
		t.Fatalf("unexpected attributes: %v", got)
	}
	if _, kept := got["custom"]; kept {
		t.Fatal("non reserved current attribute must not survive")
	}
	if len(nextClientAttributes(map[string]any{}, nil)) != 0 {
		t.Fatal("empty payload must yield empty attributes")
	}
}

func TestBuildCreateAppPayload(t *testing.T) {
	payload, err := buildCreateAppPayload(CreateAppSpec{ClientID: "c", Type: "m2m", Theme: "t", PostLogoutRedirectURIs: []string{"https://a"}})
	if err != nil {
		t.Fatal(err)
	}
	attrs, _ := payload["attributes"].(map[string]any)
	if payload["serviceAccountsEnabled"] != true || attrs[hankoServiceAttribute] != "true" || attrs["login_theme"] != "t" {
		t.Fatalf("unexpected payload: %v", payload)
	}
	if attrs[postLogoutRedirectURIAttribute] == nil {
		t.Fatal("post logout redirect attribute missing")
	}
}

func TestRetiredBoundedActors(t *testing.T) {
	a := BoundedDelegationBinding{ID: "a"}
	b := BoundedDelegationBinding{ID: "b"}
	existing := BoundedDelegationDocument{Grants: []BoundedDelegationGrant{{Actor: a}}, RetiredActors: []BoundedDelegationBinding{b}}
	got := retiredBoundedActors(existing, BoundedDelegationDocument{})
	if len(got) < 1 || got[0] != b {
		t.Fatalf("previous retired actors must be kept first: %v", got)
	}
}

func TestPrincipalKinds(t *testing.T) {
	roles, clients, orgs := principalKinds([]AuthorizationPrincipal{{Kind: "realm_role"}, {Kind: "organization"}})
	if !roles || clients || !orgs {
		t.Fatalf("got %v %v %v", roles, clients, orgs)
	}
	if _, clients, _ = principalKinds([]AuthorizationPrincipal{{Kind: "application"}}); !clients {
		t.Fatal("other kinds are clients")
	}
}

func TestWellFormedJournalAttributes(t *testing.T) {
	cases := []struct {
		name string
		repr map[string]any
		want bool
	}{
		{"absent", map[string]any{}, true},
		{"nil", map[string]any{"attributes": nil}, true},
		{"not map", map[string]any{"attributes": "x"}, false},
		{"owner not string", map[string]any{"attributes": map[string]any{authorizationOwnerAttribute: 1}}, false},
		{"ok", map[string]any{"attributes": map[string]any{authorizationOwnerAttribute: "s"}}, true},
	}
	for _, tc := range cases {
		if got := wellFormedJournalAttributes(tc.repr); got != tc.want {
			t.Errorf("%s: got %v", tc.name, got)
		}
	}
	if _, _, err := parseAuthorizationJournal(map[string]any{"attributes": "x"}, "o", "c"); !errors.Is(err, ErrAuthorizationOwnershipConflict) {
		t.Fatalf("expected ownership conflict, got %v", err)
	}
}

func TestNormalizeMapperIntrospection(t *testing.T) {
	doc := map[string]any{"protocolMapper": userAttributeMapperType, "config": map[string]any{"access.token.claim": "true"}}
	normalizeMapperIntrospection(doc)
	if doc["config"].(map[string]any)["introspection.token.claim"] != "true" {
		t.Fatal("introspection claim must default to access claim")
	}
	other := map[string]any{"protocolMapper": "x", "config": map[string]any{"access.token.claim": "true"}}
	normalizeMapperIntrospection(other)
	if _, set := other["config"].(map[string]any)["introspection.token.claim"]; set {
		t.Fatal("unrelated mapper must be untouched")
	}
}

func TestQualifiedMapperConfigEntry(t *testing.T) {
	cases := []struct {
		key, value string
		want       bool
	}{
		{"jsonType.label", "String", true}, {"jsonType.label", "x", false},
		{"multivalued", "true", true}, {"multivalued", "yes", false},
		{"usermodel.realmRoleMapping.rolePrefix", "", true}, {"usermodel.realmRoleMapping.rolePrefix", "p", false},
		{"unknown", "v", false},
	}
	for _, tc := range cases {
		if got := qualifiedMapperConfigEntry(tc.key, tc.value); got != tc.want {
			t.Errorf("%s=%q got %v", tc.key, tc.value, got)
		}
	}
}

func TestDesiredConsentScopes(t *testing.T) {
	if _, ok := desiredConsentScopes([]ConsentScope{{Name: "x", Text: ""}}); ok {
		t.Fatal("invalid scope must be rejected")
	}
	if got, ok := desiredConsentScopes(nil); !ok || len(got) != 0 {
		t.Fatal("empty input is valid")
	}
}

func TestIndexResourcePermissions(t *testing.T) {
	if _, err := indexResourcePermissions([]authorizationPermissionRepresentation{{ID: ""}}); !errors.Is(err, ErrAdoptionPrecondition) {
		t.Fatal("empty id must be rejected")
	}
	dup := []authorizationPermissionRepresentation{{ID: "1"}, {ID: "1"}}
	if _, err := indexResourcePermissions(dup); !errors.Is(err, ErrAdoptionPrecondition) {
		t.Fatal("duplicate id must be rejected")
	}
	got, err := indexResourcePermissions([]authorizationPermissionRepresentation{{ID: "1"}})
	if err != nil || got["1"].Type != "resource" {
		t.Fatalf("unexpected %v %v", got, err)
	}
}
