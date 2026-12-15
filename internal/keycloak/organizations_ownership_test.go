package keycloak

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

const (
	ozList = "GET /admin/realms/acme/organizations?first=0&max=100"
	ozOrg  = "/admin/realms/acme/organizations/org-1"
	ozIDPs = ozOrg + "/identity-providers"
)

var ozMarker = map[string][]string{"hanko.sh/organization-uid": {"uid-1"}}

func ozSpec() OrganizationSpec {
	return OrganizationSpec{Alias: "acme", Name: "Acme", Domains: []string{"acme.test"}, Attributes: ozMarker,
		OwnershipAttributes: ozMarker, RequireOwnership: true}
}

func TestGetOrganizationByAlias(t *testing.T) {
	_, client := newRouteFake(t, map[string]routeReply{
		ozList:         {body: `[{"id":"org-1","name":"Acme","alias":"acme"}]`},
		"GET " + ozOrg: {body: `{"id":"org-1","name":"Acme","alias":"acme","enabled":true}`},
	})
	ctx := context.Background()
	org, err := client.GetOrganizationByAlias(ctx, "acme", "acme")
	if err != nil || org == nil || !org.Enabled {
		t.Fatalf("org = %+v, %v", org, err)
	}
	if org, err := client.GetOrganizationByAlias(ctx, "acme", "absent"); err != nil || org != nil {
		t.Fatalf("absent = %+v, %v", org, err)
	}
	if _, err := client.GetOrganization(ctx, "acme", "missing"); err == nil {
		t.Fatal("missing organization read succeeded")
	}
}

func TestEnsureOrganizationRequiresOwnership(t *testing.T) {
	owned := `{"id":"org-1","name":"Acme","alias":"acme","enabled":true,"domains":[{"name":"acme.test"}],"attributes":{"hanko.sh/organization-uid":["uid-1"]}}`
	for _, tc := range []struct {
		name   string
		routes map[string]routeReply
		spec   func(*OrganizationSpec)
		id     string
		want   error
	}{
		{"owned and aligned", map[string]routeReply{ozList: {body: `[{"id":"org-1","alias":"acme"}]`}, "GET " + ozOrg: {body: owned}}, func(*OrganizationSpec) {}, "org-1", nil},
		{"foreign marker", map[string]routeReply{ozList: {body: `[{"id":"org-1","alias":"acme"}]`},
			"GET " + ozOrg: {body: strings.Replace(owned, "uid-1", "uid-2", 1)}}, func(*OrganizationSpec) {}, "", ErrOrganizationOwnershipConflict},
		{"unreadable owned read", map[string]routeReply{ozList: {body: `[{"id":"org-1","alias":"acme"}]`}}, func(*OrganizationSpec) {}, "", nil},
		{"unreadable list", map[string]routeReply{}, func(*OrganizationSpec) {}, "", nil},
		{"adopted without preservation", map[string]routeReply{ozList: {body: `[{"id":"org-1","alias":"acme"}]`},
			"GET " + ozOrg: {body: strings.Replace(owned, `"attributes":{`, `"attributes":{"hanko.sh/adoption-receipt":["r"],`, 1)}}, func(*OrganizationSpec) {}, "", ErrAdoptionPrecondition},
		{"concurrent create", map[string]routeReply{ozList: {body: `[]`}, "POST /admin/realms/acme/organizations": {status: http.StatusConflict}},
			func(*OrganizationSpec) {}, "", ErrOrganizationOwnershipConflict},
		{"created without location", map[string]routeReply{ozList: {body: `[]`}, "POST /admin/realms/acme/organizations": {status: http.StatusCreated}},
			func(*OrganizationSpec) {}, "", ErrOrganizationOwnershipConflict},
		{"create refused", map[string]routeReply{ozList: {body: `[]`}, "POST /admin/realms/acme/organizations": {status: http.StatusBadRequest}},
			func(*OrganizationSpec) {}, "", nil},
		{"legacy conflict vanished", map[string]routeReply{ozList: {body: `[]`}, "POST /admin/realms/acme/organizations": {status: http.StatusConflict}},
			func(s *OrganizationSpec) { s.RequireOwnership = false }, "", nil},
		{"drift update refused", map[string]routeReply{ozList: {body: `[{"id":"org-1","alias":"acme"}]`},
			"GET " + ozOrg: {body: owned}, "PUT " + ozOrg: {status: http.StatusBadRequest}}, func(s *OrganizationSpec) { s.Name = "Renamed" }, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := ozSpec()
			tc.spec(&spec)
			_, client := newRouteFake(t, tc.routes)
			id, err := client.EnsureOrganization(context.Background(), "acme", spec)
			if tc.id != "" {
				if err != nil || id != tc.id {
					t.Fatalf("id = %q, %v", id, err)
				}
				return
			}
			if err == nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestEnsureOrganizationsEnabledRefusals(t *testing.T) {
	_, client := newRouteFake(t, map[string]routeReply{})
	if err := client.EnsureOrganizationsEnabled(context.Background(), "acme"); err == nil {
		t.Fatal("unreadable realm accepted")
	}
	_, client = newRouteFake(t, map[string]routeReply{
		"GET /admin/realms/acme": {body: `{"realm":"acme"}`},
		"PUT /admin/realms/acme": {status: http.StatusForbidden},
	})
	var status *StatusError
	if err := client.EnsureOrganizationsEnabled(context.Background(), "acme"); !errors.As(err, &status) || status.Code != http.StatusForbidden {
		t.Fatalf("err = %v", err)
	}
}

func TestDeleteOrganizationRefusal(t *testing.T) {
	_, client := newRouteFake(t, map[string]routeReply{"DELETE " + ozOrg: {status: http.StatusConflict}})
	var status *StatusError
	if err := client.DeleteOrganization(context.Background(), "acme", "org-1"); !errors.As(err, &status) || status.Code != http.StatusConflict {
		t.Fatalf("err = %v", err)
	}
}

func TestOrganizationIdentityProviderAdditiveAndRefusals(t *testing.T) {
	fake, client := newRouteFake(t, map[string]routeReply{
		"GET " + ozIDPs:  {body: `[{"alias":"foreign"}]`},
		"POST " + ozIDPs: {status: http.StatusNoContent},
	})
	ctx := context.Background()
	if err := client.EnsureOrganizationIdentityProviderAdditive(ctx, "acme", "org-1", "corp"); err != nil {
		t.Fatal(err)
	}
	if fake.called("DELETE "+ozIDPs+"/foreign") || fake.bodies["POST "+ozIDPs] != "corp" {
		t.Fatalf("calls = %v", fake.calls)
	}
	fake.routes["POST "+ozIDPs] = routeReply{status: http.StatusConflict}
	if err := client.EnsureOrganizationIdentityProviderAdditive(ctx, "acme", "org-1", "corp"); err == nil {
		t.Fatal("refused link accepted")
	}
	fake.routes["DELETE "+ozIDPs+"/foreign"] = routeReply{status: http.StatusForbidden}
	if err := client.EnsureOrganizationIdentityProvider(ctx, "acme", "org-1", "corp"); err == nil {
		t.Fatal("refused unlink accepted")
	}
	delete(fake.routes, "GET "+ozIDPs)
	if err := client.EnsureOrganizationIdentityProvider(ctx, "acme", "org-1", "corp"); err == nil {
		t.Fatal("unreadable links accepted")
	}
}

func TestOrganizationDriftAndOwnershipEdges(t *testing.T) {
	spec := ozSpec()
	aligned := Organization{Name: "Acme", Enabled: true, Domains: []OrganizationDomain{{Name: "acme.test"}}, Attributes: ozMarker}
	if organizationDrifted(aligned, spec) {
		t.Fatal("aligned organization drifted")
	}
	for name, observed := range map[string]Organization{
		"disabled":        {Name: "Acme", Domains: aligned.Domains, Attributes: ozMarker},
		"other domain":    {Name: "Acme", Enabled: true, Domains: []OrganizationDomain{{Name: "other.test"}}, Attributes: ozMarker},
		"missing marker":  {Name: "Acme", Enabled: true, Domains: aligned.Domains},
		"other marker":    {Name: "Acme", Enabled: true, Domains: aligned.Domains, Attributes: map[string][]string{"hanko.sh/organization-uid": {"x"}}},
		"missing domains": {Name: "Acme", Enabled: true, Attributes: ozMarker},
	} {
		if !organizationDrifted(observed, spec) {
			t.Errorf("%s: not drifted", name)
		}
	}
	if OrganizationMatchesOwnership(nil, ozMarker, "") || OrganizationMatchesOwnership(&Organization{ID: "x"}, ozMarker, "") ||
		!OrganizationMatchesOwnership(&Organization{ID: "legacy"}, ozMarker, "legacy") ||
		OrganizationMatchesOwnership(&Organization{Attributes: map[string][]string{"hanko.sh/organization-uid": {"x"}}}, ozMarker, "") {
		t.Fatal("ownership marker semantics")
	}
}
