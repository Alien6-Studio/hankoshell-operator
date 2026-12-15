package keycloak

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// routeReply is one canned provider answer keyed by "METHOD path".
type routeReply struct {
	status   int
	body     string
	location string
}

// routeFake serves canned admin replies and records every non-token request.
type routeFake struct {
	mu     sync.Mutex
	routes map[string]routeReply
	calls  []string
	bodies map[string]string
}

func newRouteFake(t *testing.T, routes map[string]routeReply) (*routeFake, *Client) {
	t.Helper()
	fake := &routeFake{routes: routes, bodies: map[string]string{}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == orgProbeTokenPath {
			_, _ = w.Write([]byte(`{"access_token":"token","expires_in":60}`))
			return
		}
		key := r.Method + " " + r.URL.EscapedPath()
		if r.URL.RawQuery != "" {
			key += "?" + r.URL.RawQuery
		}
		raw, _ := io.ReadAll(r.Body)
		fake.mu.Lock()
		fake.calls = append(fake.calls, key)
		fake.bodies[key] = string(raw)
		reply, ok := fake.routes[key]
		fake.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		if reply.location != "" {
			w.Header().Set("Location", reply.location)
		}
		if reply.status != 0 {
			w.WriteHeader(reply.status)
		}
		_, _ = w.Write([]byte(reply.body))
	}))
	t.Cleanup(server.Close)
	return fake, New(server.URL, "client", "secret", WithInsecureHTTP())
}

func (f *routeFake) called(key string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, call := range f.calls {
		if call == key {
			return true
		}
	}
	return false
}

const groupDemoPath = "/admin/realms/acme/group-by-path/alien6/demo"

func TestGroupSpecPath(t *testing.T) {
	if got := (GroupSpec{Name: "alien6"}).groupPath(); got != "/alien6" {
		t.Fatalf("top-level path = %q", got)
	}
	if got := (GroupSpec{Name: "demo", ParentPath: "/alien6/"}).groupPath(); got != "/alien6/demo" {
		t.Fatalf("child path = %q", got)
	}
}

func TestGetGroupReads(t *testing.T) {
	_, client := newRouteFake(t, map[string]routeReply{
		"GET " + groupDemoPath:                  {body: `{"id":"g1","name":"demo","path":"/alien6/demo"}`},
		"GET /admin/realms/acme/groups/g1":      {body: `{"id":"g1","name":"demo"}`},
		"GET /admin/realms/acme/groups/missing": {status: http.StatusNotFound},
	})
	ctx := context.Background()
	group, err := client.GetGroupByPath(ctx, "acme", "/alien6/demo")
	if err != nil || group.ID != "g1" {
		t.Fatalf("GetGroupByPath = %#v, %v", group, err)
	}
	if group, err = client.GetGroup(ctx, "acme", "g1"); err != nil || group.Name != "demo" {
		t.Fatalf("GetGroup = %#v, %v", group, err)
	}
	if _, err = client.GetGroup(ctx, "acme", "missing"); !IsNotFound(err) {
		t.Fatalf("GetGroup missing error = %v", err)
	}
}

func TestEnsureGroupCreatesChildFromLocation(t *testing.T) {
	fake, client := newRouteFake(t, map[string]routeReply{
		"POST /admin/realms/acme/groups/parent/children": {status: http.StatusCreated, location: "http://kc/admin/realms/acme/groups/new-id"},
	})
	id, err := client.EnsureGroup(context.Background(), "acme", GroupSpec{Name: "demo", ParentID: "parent", ParentPath: "/alien6"})
	if err != nil || id != "new-id" {
		t.Fatalf("EnsureGroup = %q, %v", id, err)
	}
	if !strings.Contains(fake.bodies["POST /admin/realms/acme/groups/parent/children"], `"name":"demo"`) {
		t.Fatalf("create payload = %q", fake.bodies["POST /admin/realms/acme/groups/parent/children"])
	}
}

func TestEnsureGroupConflictPaths(t *testing.T) {
	owner := map[string][]string{"hanko.sh/owner": {"uid-1"}}
	routes := map[string]routeReply{
		"POST /admin/realms/acme/groups": {status: http.StatusConflict},
	}
	_, client := newRouteFake(t, routes)
	spec := GroupSpec{Name: "solo", RequireOwnership: true, OwnershipAttributes: owner}
	if _, err := client.EnsureGroup(context.Background(), "acme", spec); !errors.Is(err, ErrGroupOwnershipConflict) {
		t.Fatalf("strict concurrent create error = %v", err)
	}

	// Legacy realms adopt the concurrently created group by path.
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == orgProbeTokenPath:
			_, _ = w.Write([]byte(`{"access_token":"token","expires_in":60}`))
		case r.Method == http.MethodGet && r.URL.Path == "/admin/realms/acme/group-by-path/solo":
			calls++
			if calls == 1 {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(`{"id":"adopted","name":"solo","path":"/solo"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/admin/realms/acme/groups":
			w.WriteHeader(http.StatusConflict)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	legacy := New(server.URL, "client", "secret", WithInsecureHTTP())
	id, err := legacy.EnsureGroup(context.Background(), "acme", GroupSpec{Name: "solo"})
	if err != nil || id != "adopted" {
		t.Fatalf("legacy adoption = %q, %v", id, err)
	}
}

func TestEnsureGroupRejectsUnexpectedStatus(t *testing.T) {
	_, client := newRouteFake(t, map[string]routeReply{
		"POST /admin/realms/acme/groups": {status: http.StatusForbidden},
	})
	if _, err := client.EnsureGroup(context.Background(), "acme", GroupSpec{Name: "solo"}); err == nil || !strings.Contains(err.Error(), "keycloak 403") {
		t.Fatalf("EnsureGroup error = %v", err)
	}
}

func TestEnsureGroupExistingOwnership(t *testing.T) {
	owner := map[string][]string{"hanko.sh/owner": {"uid-1"}}
	_, client := newRouteFake(t, map[string]routeReply{
		"GET " + groupDemoPath:                                {body: `{"id":"g1","name":"demo","path":"/alien6/demo","attributes":{"hanko.sh/owner":["uid-1"]}}`},
		"GET /admin/realms/acme/group-by-path/alien6/foreign": {body: `{"id":"g2","name":"foreign","path":"/alien6/foreign","attributes":{"hanko.sh/owner":["uid-2"]}}`},
		"GET /admin/realms/acme/group-by-path/alien6/adopted": {body: `{"id":"g3","name":"adopted","path":"/alien6/adopted","attributes":{"hanko.sh/owner":["uid-1"],"` + adoptionReceiptAttribute + `":["r"]}}`},
	})
	ctx := context.Background()
	id, err := client.EnsureGroup(ctx, "acme", GroupSpec{Name: "demo", ParentPath: "/alien6", RequireOwnership: true, OwnershipAttributes: owner})
	if err != nil || id != "g1" {
		t.Fatalf("owned group = %q, %v", id, err)
	}
	if _, err = client.EnsureGroup(ctx, "acme", GroupSpec{Name: "foreign", ParentPath: "/alien6", RequireOwnership: true, OwnershipAttributes: owner}); !errors.Is(err, ErrGroupOwnershipConflict) {
		t.Fatalf("foreign group error = %v", err)
	}
	if _, err = client.EnsureGroup(ctx, "acme", GroupSpec{Name: "adopted", ParentPath: "/alien6", OwnershipAttributes: owner}); !errors.Is(err, ErrAdoptionPrecondition) {
		t.Fatalf("adopted group without explicit preservation error = %v", err)
	}
}

func TestGroupMatchesOwnershipLegacyID(t *testing.T) {
	if GroupMatchesOwnership(nil, nil, "id") {
		t.Fatal("nil group must not match")
	}
	if !GroupMatchesOwnership(&Group{ID: "legacy"}, map[string][]string{"k": {"v"}}, "legacy") {
		t.Fatal("markerless group with recorded legacy ID must match")
	}
	if GroupMatchesOwnership(&Group{ID: "other"}, map[string][]string{"k": {"v"}}, "legacy") {
		t.Fatal("markerless group with another ID must not match")
	}
}

func TestAssignRealmRolesToGroupAddsOnlyMissing(t *testing.T) {
	mapPath := "/admin/realms/acme/groups/g1/role-mappings/realm"
	fake, client := newRouteFake(t, map[string]routeReply{
		"GET " + mapPath:                      {body: `[{"id":"r1","name":"viewer"}]`},
		"GET /admin/realms/acme/roles/editor": {body: `{"id":"r2","name":"editor"}`},
		"POST " + mapPath:                     {status: http.StatusNoContent},
	})
	ctx := context.Background()
	if err := client.AssignRealmRolesToGroup(ctx, "acme", "g1", nil); err != nil {
		t.Fatalf("empty assignment: %v", err)
	}
	if err := client.AssignRealmRolesToGroup(ctx, "acme", "g1", []string{"viewer", "editor"}); err != nil {
		t.Fatalf("AssignRealmRolesToGroup: %v", err)
	}
	if body := fake.bodies["POST "+mapPath]; !strings.Contains(body, `"editor"`) || strings.Contains(body, `"viewer"`) {
		t.Fatalf("posted mapping = %q", body)
	}
	if err := client.AssignRealmRolesToGroup(ctx, "acme", "g1", []string{"absent"}); err == nil {
		t.Fatal("unknown realm role must fail")
	}
}

func TestAssignRealmRolesToGroupAllPresentIsNoop(t *testing.T) {
	mapPath := "/admin/realms/acme/groups/g1/role-mappings/realm"
	fake, client := newRouteFake(t, map[string]routeReply{
		"GET " + mapPath: {body: `[{"id":"r1","name":"viewer"}]`},
	})
	if err := client.AssignRealmRolesToGroup(context.Background(), "acme", "g1", []string{"viewer"}); err != nil {
		t.Fatalf("AssignRealmRolesToGroup: %v", err)
	}
	if fake.called("POST " + mapPath) {
		t.Fatal("already mapped roles must not be rewritten")
	}
}

func TestDeleteGroupStatuses(t *testing.T) {
	_, client := newRouteFake(t, map[string]routeReply{
		"DELETE /admin/realms/acme/groups/gone":   {status: http.StatusNotFound},
		"DELETE /admin/realms/acme/groups/g1":     {status: http.StatusNoContent},
		"DELETE /admin/realms/acme/groups/locked": {status: http.StatusForbidden},
	})
	ctx := context.Background()
	if err := client.DeleteGroup(ctx, "acme", "g1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := client.DeleteGroup(ctx, "acme", "gone"); err != nil {
		t.Fatalf("delete missing: %v", err)
	}
	var status *StatusError
	if err := client.DeleteGroup(ctx, "acme", "locked"); !errors.As(err, &status) || status.Code != http.StatusForbidden {
		t.Fatalf("delete forbidden error = %v", err)
	}
}

func TestHasGroupChildren(t *testing.T) {
	_, client := newRouteFake(t, map[string]routeReply{
		"GET /admin/realms/acme/groups/g1/children?first=0&max=1&briefRepresentation=true": {body: `[{"id":"c1","name":"child"}]`},
		"GET /admin/realms/acme/groups/g2/children?first=0&max=1&briefRepresentation=true": {body: `[]`},
	})
	ctx := context.Background()
	if has, err := client.HasGroupChildren(ctx, "acme", "g1"); err != nil || !has {
		t.Fatalf("g1 children = %v, %v", has, err)
	}
	if has, err := client.HasGroupChildren(ctx, "acme", "g2"); err != nil || has {
		t.Fatalf("g2 children = %v, %v", has, err)
	}
	if _, err := client.HasGroupChildren(ctx, "acme", "g3"); err == nil {
		t.Fatal("unreadable children must fail")
	}
}

func TestGroupRoleMappingsWithin(t *testing.T) {
	_, client := newRouteFake(t, map[string]routeReply{
		"GET /admin/realms/acme/groups/g1/role-mappings": {body: `{"realmMappings":[{"name":"viewer"}],"clientMappings":{"app":{"id":"c1","client":"app","mappings":[{"name":"ADMIN"}]}}}`},
	})
	ctx := context.Background()
	within, err := client.GroupRoleMappingsWithin(ctx, "acme", "g1", []string{"viewer"}, map[string][]string{"app": {"ADMIN"}})
	if err != nil || !within {
		t.Fatalf("declared mappings = %v, %v", within, err)
	}
	if within, _ = client.GroupRoleMappingsWithin(ctx, "acme", "g1", nil, map[string][]string{"app": {"ADMIN"}}); within {
		t.Fatal("undeclared realm role must leave the boundary")
	}
	if within, _ = client.GroupRoleMappingsWithin(ctx, "acme", "g1", []string{"viewer"}, nil); within {
		t.Fatal("undeclared client role must leave the boundary")
	}
	if _, err = client.GroupRoleMappingsWithin(ctx, "acme", "g2", nil, nil); err == nil {
		t.Fatal("unreadable mappings must fail")
	}
}

func TestGetGroupEffectiveRoleClosure(t *testing.T) {
	_, client := newRouteFake(t, map[string]routeReply{
		"GET /admin/realms/acme/groups/g1/role-mappings":           {body: `{"realmMappings":[{"name":"viewer"}],"clientMappings":{"app":{"id":"c1","client":"app","mappings":[{"name":"ADMIN"}]}}}`},
		"GET /admin/realms/acme/roles/viewer":                      {body: `{"id":"r1","name":"viewer"}`},
		"GET /admin/realms/acme/clients/c1/roles/ADMIN":            {body: `{"id":"r2","name":"ADMIN","composite":true}`},
		"GET /admin/realms/acme/clients/c1/roles/ADMIN/composites": {body: `[{"id":"r1","name":"viewer"},{"id":"r3","name":"auditor"}]`},
		"GET /admin/realms/acme/groups/g2/role-mappings":           {body: `{"clientMappings":{"app":{"client":"app","mappings":[{"name":"ADMIN"}]}}}`},
		"GET /admin/realms/acme/groups/g3/role-mappings":           {body: `{"realmMappings":[{"name":"missing"}]}`},
		"GET /admin/realms/acme/groups/g4/role-mappings":           {body: `{"clientMappings":{"app":{"id":"c1","client":"app","mappings":[{"name":"missing"}]}}}`},
	})
	ctx := context.Background()
	closure, err := client.GetGroupEffectiveRoleClosure(ctx, "acme", "g1")
	if err != nil {
		t.Fatalf("closure: %v", err)
	}
	names := map[string]int{}
	for _, role := range closure {
		names[role.Name]++
	}
	if names["viewer"] != 1 || names["ADMIN"] != 1 || names["auditor"] != 1 || len(closure) != 3 {
		t.Fatalf("closure = %#v", closure)
	}
	for _, group := range []string{"g2", "g3", "g4", "g5"} {
		if _, err := client.GetGroupEffectiveRoleClosure(ctx, "acme", group); err == nil {
			t.Fatalf("closure of %s must fail closed", group)
		}
	}
}
