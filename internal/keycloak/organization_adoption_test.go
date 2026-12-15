package keycloak

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Alien6-Studio/hankoshell-operator/internal/adoption"
	"github.com/Alien6-Studio/hankoshell-operator/internal/organization"
)

const (
	orgRealm          = "/admin/realms/acme"
	orgChildrenQuery  = "/children?briefRepresentation=false&first=0&max=100"
	orgDemoGroup      = orgRealm + "/groups/g-demo"
	orgNative         = orgRealm + "/organizations/o-1"
	orgDemoGroupDoc   = `{"id":"g-demo","name":"demo","path":"/alien6/demo","parentId":"g-root","attributes":{}}`
	orgNativeDoc      = `{"id":"o-1","name":"Demo","alias":"demo","enabled":true,"domains":[],"attributes":{}}`
	orgListRoute      = "GET " + orgRealm + "/organizations?first=0&max=100"
	orgIdentityRoute  = "GET " + orgNative + "/identity-providers"
	orgDemoGroupRoute = "GET " + orgDemoGroup
)

func organizationRoutes() map[string]routeReply {
	return map[string]routeReply{
		"GET " + orgRealm + "/group-by-path/alien6/demo": {body: `{"id":"g-demo","name":"demo","path":"/alien6/demo"}`},
		orgDemoGroupRoute: {body: orgDemoGroupDoc},
		"GET " + orgRealm + "/group-by-path/alien6":             {body: `{"id":"g-root","name":"alien6","path":"/alien6"}`},
		"GET " + orgRealm + "/groups/g-root" + orgChildrenQuery: {body: `[{"id":"g-demo","name":"demo","path":"/alien6/demo"}]`},
		"GET " + orgDemoGroup + orgChildrenQuery:                {body: `[]`},
		"GET " + orgDemoGroup + "/role-mappings":                {body: `{"realmMappings":[{"id":"r-1","name":"viewer"}],"clientMappings":{"app":{"id":"c-1","client":"app","mappings":[{"id":"r-2","name":"editor"}]}}}`},
		orgListRoute:                                            {body: `[{"id":"o-1","name":"Demo","alias":"demo"}]`},
		"GET " + orgNative:                                      {body: orgNativeDoc},
		orgIdentityRoute:                                        {body: `[{"alias":"google"}]`},
	}
}

func organizationReceipt(t *testing.T, uid string) string {
	t.Helper()
	receipt, err := adoption.Receipt{ContractVersion: adoption.Version, TargetKind: "HankoOrganization", TargetUID: uid, CandidateHash: "sha256:" + strings.Repeat("a", 64)}.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return receipt
}

func TestReadOrganizationOwnershipChildWithNative(t *testing.T) {
	_, client := newRouteFake(t, organizationRoutes())
	s, err := client.ReadOrganizationOwnership(context.Background(), "acme", "/alien6/demo", "demo")
	if err != nil {
		t.Fatal(err)
	}
	if s.ParentID != "g-root" || s.Group.ID != "g-demo" || s.Organization == nil || s.Organization.ID != "o-1" {
		t.Fatalf("snapshot = %+v", s)
	}
	if len(s.Roles) != 2 || !s.Roles[1].ClientRole || s.Roles[1].ContainerID != "c-1" || len(s.Links) != 1 || s.Links[0] != "google" {
		t.Fatalf("roles/links = %+v %v", s.Roles, s.Links)
	}
	if !s.QualifiedRoots() || !s.SameSemantics(s) || s.SameSemantics(nil) {
		t.Fatal("a fresh snapshot is qualified and equal to itself")
	}
	other := *s
	other.Links = []string{"github"}
	if s.SameSemantics(&other) {
		t.Fatal("identity provider links are semantic")
	}
	other = *s
	other.Roles = []RealmRole{s.Roles[1], s.Roles[0]}
	if !s.SameSemantics(&other) {
		t.Fatal("role order is not semantic")
	}
}

func TestReadOrganizationOwnershipTopLevel(t *testing.T) {
	routes := map[string]routeReply{
		"GET " + orgRealm + "/group-by-path/alien6":                                             {body: `{"id":"g-root","name":"alien6","path":"/alien6"}`},
		"GET " + orgRealm + "/groups/g-root":                                                    {body: `{"id":"g-root","name":"alien6","path":"/alien6","attributes":{}}`},
		"GET " + orgRealm + "/groups/g-root/children?briefRepresentation=false&first=0&max=100": {body: `[]`},
		"GET " + orgRealm + "/groups/g-root/role-mappings":                                      {body: `{}`},
	}
	_, client := newRouteFake(t, routes)
	s, err := client.ReadOrganizationOwnership(context.Background(), "acme", "/alien6", "")
	if err != nil || s.ParentID != "" || s.Organization != nil {
		t.Fatalf("top-level snapshot = %+v, %v", s, err)
	}
	routes["GET "+orgRealm+"/groups/g-root"] = routeReply{body: `{"id":"g-root","name":"alien6","path":"/alien6","parentId":"g-x"}`}
	if _, err := client.ReadOrganizationOwnership(context.Background(), "acme", "/alien6", ""); !errors.Is(err, ErrAdoptionPrecondition) {
		t.Fatalf("top-level group with a parent = %v", err)
	}
}

func TestReadOrganizationOwnershipRefusesDrift(t *testing.T) {
	cases := map[string]func(map[string]routeReply){
		"moved group": func(r map[string]routeReply) {
			r[orgDemoGroupRoute] = routeReply{body: `{"id":"g-demo","name":"demo","path":"/other/demo"}`}
		},
		"unlisted child": func(r map[string]routeReply) {
			r["GET "+orgRealm+"/groups/g-root"+orgChildrenQuery] = routeReply{body: `[]`}
		},
		"foreign parent": func(r map[string]routeReply) {
			r[orgDemoGroupRoute] = routeReply{body: strings.Replace(orgDemoGroupDoc, "g-root", "g-x", 1)}
		},
		"missing native":    func(r map[string]routeReply) { r[orgListRoute] = routeReply{body: `[]`} },
		"native without id": func(r map[string]routeReply) { r[orgListRoute] = routeReply{body: `[{"name":"Demo","alias":"demo"}]`} },
		"renamed native": func(r map[string]routeReply) {
			r["GET "+orgNative] = routeReply{body: strings.Replace(orgNativeDoc, `"demo"`, `"other"`, 1)}
		},
		"duplicate idp alias": func(r map[string]routeReply) {
			r[orgIdentityRoute] = routeReply{body: `[{"alias":"google"},{"alias":"google"}]`}
		},
		"empty idp alias": func(r map[string]routeReply) { r[orgIdentityRoute] = routeReply{body: `[{"alias":""}]`} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			routes := organizationRoutes()
			mutate(routes)
			_, client := newRouteFake(t, routes)
			if _, err := client.ReadOrganizationOwnership(context.Background(), "acme", "/alien6/demo", "demo"); !errors.Is(err, ErrAdoptionPrecondition) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	routes := organizationRoutes()
	delete(routes, "GET "+orgRealm+"/group-by-path/alien6/demo")
	_, client := newRouteFake(t, routes)
	if _, err := client.ReadOrganizationOwnership(context.Background(), "acme", "/alien6/demo", ""); err == nil {
		t.Fatal("a missing group must fail")
	}
}

func TestOrganizationOwnershipPredicates(t *testing.T) {
	receipt := organizationReceipt(t, "uid")
	owned := map[string][]string{organization.OwnerName: {"demo"}, organization.OwnerNamespace: {"ns"}, organization.OwnerUID: {"uid"}}
	withReceipt := map[string][]string{adoption.ReceiptKey: {receipt}}
	for k, v := range owned {
		withReceipt[k] = v
	}
	foreign := map[string][]string{adoption.ApplicationOwnerKey: {"x"}}
	for k, v := range owned {
		foreign[k] = v
	}
	if !OrganizationUnmarked(map[string][]string{"plain": {"x"}}) || OrganizationUnmarked(owned) {
		t.Fatal("unmarked")
	}
	if !OrganizationOwned(owned, "demo", "ns", "uid") || OrganizationOwned(owned, "demo", "ns", "other") || OrganizationOwned(foreign, "demo", "ns", "uid") {
		t.Fatal("owned")
	}
	if !OrganizationExactReceipt(withReceipt, "demo", "ns", "uid", receipt) || OrganizationExactReceipt(owned, "demo", "ns", "uid", receipt) {
		t.Fatal("exact receipt")
	}
	foreign[adoption.ReceiptKey] = []string{receipt}
	if OrganizationExactReceipt(foreign, "demo", "ns", "uid", receipt) {
		t.Fatal("another reserved owner key breaks the receipt")
	}
}

func markExpected(t *testing.T) *OrganizationOwnershipSnapshot {
	t.Helper()
	s := &OrganizationOwnershipSnapshot{Group: Group{ID: "g-demo"}, Organization: &Organization{ID: "o-1"}}
	if json.Unmarshal([]byte(orgDemoGroupDoc), &s.group) != nil || json.Unmarshal([]byte(orgNativeDoc), &s.native) != nil {
		t.Fatal("decode fixture")
	}
	return s
}

func TestMarkOrganizationMemberAdoption(t *testing.T) {
	receipt := organizationReceipt(t, "uid")
	adopter := OrganizationAdopter{Name: "demo", Namespace: "ns", UID: "uid", Receipt: receipt}
	routes := map[string]routeReply{
		orgDemoGroupRoute:     {body: orgDemoGroupDoc},
		"PUT " + orgDemoGroup: {status: 204},
		"GET " + orgNative:    {body: orgNativeDoc},
		"PUT " + orgNative:    {status: 204},
	}
	fake, client := newRouteFake(t, routes)
	ctx := context.Background()
	if err := client.MarkOrganizationMemberAdoption(ctx, "acme", markExpected(t), false, adopter); err != nil {
		t.Fatal(err)
	}
	var put map[string]any
	if err := json.Unmarshal([]byte(fake.bodies["PUT "+orgDemoGroup]), &put); err != nil {
		t.Fatal(err)
	}
	if _, ok := put["path"]; ok || put["attributes"].(map[string]any)[adoption.ReceiptKey] == nil {
		t.Fatalf("group checkpoint = %v", put)
	}
	if err := client.MarkOrganizationMemberAdoption(ctx, "acme", markExpected(t), true, adopter); err != nil || !fake.called("PUT "+orgNative) {
		t.Fatalf("native mark = %v", err)
	}

	marked := `{"id":"o-1","name":"Demo","alias":"demo","enabled":true,"domains":[],"attributes":{"hanko.sh/organization-name":["demo"],"hanko.sh/organization-namespace":["ns"],"hanko.sh/organization-uid":["uid"],"hanko.sh/adoption-receipt":[` + jsonString(receipt) + `]}}`
	routes["GET "+orgNative] = routeReply{body: marked}
	fake.calls = nil
	if err := client.MarkOrganizationMemberAdoption(ctx, "acme", markExpected(t), true, adopter); err != nil || fake.called("PUT "+orgNative) {
		t.Fatalf("exact receipt replay must not write: %v", err)
	}
	other := OrganizationAdopter{Name: "demo", Namespace: "ns", UID: "uid", Receipt: organizationReceiptHash(t, "uid", "b")}
	if err := client.MarkOrganizationMemberAdoption(ctx, "acme", markExpected(t), true, other); !errors.Is(err, ErrAdoptionPrecondition) {
		t.Fatalf("a different receipt must be refused: %v", err)
	}
	routes["GET "+orgNative] = routeReply{body: strings.Replace(orgNativeDoc, `"Demo"`, `"Drifted"`, 1)}
	if err := client.MarkOrganizationMemberAdoption(ctx, "acme", markExpected(t), true, adopter); !errors.Is(err, ErrAdoptionPrecondition) {
		t.Fatalf("drift must be refused: %v", err)
	}
	routes["GET "+orgNative] = routeReply{status: 500}
	if err := client.MarkOrganizationMemberAdoption(ctx, "acme", markExpected(t), true, adopter); err == nil {
		t.Fatal("read failure must surface")
	}

	refusals := map[string]struct {
		expected *OrganizationOwnershipSnapshot
		native   bool
		adopter  OrganizationAdopter
	}{
		"bad receipt": {markExpected(t), false, OrganizationAdopter{UID: "uid", Receipt: "{}"}},
		"other uid":   {markExpected(t), false, OrganizationAdopter{UID: "other", Receipt: receipt}},
		"no snapshot": {nil, false, adopter},
		"no native":   {&OrganizationOwnershipSnapshot{}, true, adopter},
	}
	for name, c := range refusals {
		if err := client.MarkOrganizationMemberAdoption(ctx, "acme", c.expected, c.native, c.adopter); !errors.Is(err, ErrAdoptionPrecondition) {
			t.Fatalf("%s = %v", name, err)
		}
	}
}

func organizationReceiptHash(t *testing.T, uid, digit string) string {
	t.Helper()
	receipt, err := adoption.Receipt{ContractVersion: adoption.Version, TargetKind: "HankoOrganization", TargetUID: uid, CandidateHash: "sha256:" + strings.Repeat(digit, 64)}.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return receipt
}

func jsonString(value string) string {
	b, _ := json.Marshal(value)
	return string(b)
}

func TestOrganizationQualifiedRoots(t *testing.T) {
	if (*OrganizationOwnershipSnapshot)(nil).QualifiedRoots() {
		t.Fatal("nil snapshot")
	}
	if (&OrganizationOwnershipSnapshot{group: map[string]any{"access": true}}).QualifiedRoots() {
		t.Fatal("unknown group field")
	}
	if (&OrganizationOwnershipSnapshot{native: map[string]any{"description": "text"}}).QualifiedRoots() {
		t.Fatal("non-empty description")
	}
	if !(&OrganizationOwnershipSnapshot{native: map[string]any{"description": ""}}).QualifiedRoots() {
		t.Fatal("empty description is allowed")
	}
}

func TestOrganizationMembershipExistence(t *testing.T) {
	routes := map[string]routeReply{
		"GET " + orgDemoGroup + "/members?first=0&max=1&briefRepresentation=true": {body: `[{"id":"u"}]`},
		"GET " + orgNative + "/members?first=0&max=1":                             {body: `[]`},
	}
	_, client := newRouteFake(t, routes)
	ctx := context.Background()
	if has, err := client.HasGroupMembers(ctx, "acme", "g-demo"); err != nil || !has {
		t.Fatalf("group members = %v, %v", has, err)
	}
	if has, err := client.HasOrganizationMembers(ctx, "acme", "o-1"); err != nil || has {
		t.Fatalf("organization members = %v, %v", has, err)
	}
	routes["GET "+orgNative+"/members?first=0&max=1"] = routeReply{body: `[{},{}]`}
	if _, err := client.HasOrganizationMembers(ctx, "acme", "o-1"); !errors.Is(err, ErrAuthorizationReadLimit) {
		t.Fatalf("oversized page = %v", err)
	}
}
