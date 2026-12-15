package keycloak

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const invBase = "/admin/realms/acme/clients/rs-id/authz/resource-server"

func TestInventoryRoleChildrenAndOrganizationsFeature(t *testing.T) {
	_, client := newRouteFake(t, map[string]routeReply{
		"GET /admin/realms/acme/roles/admin/composites":                 {body: `[{"id":"r1","name":"reader"}]`},
		"GET /admin/realms/acme/clients/app-id/roles/editor/composites": {body: `[]`},
		"GET /admin/realms/acme":                                        {body: `{"organizationsEnabled":true}`},
	})
	ctx := context.Background()
	children, err := client.InventoryRoleChildren(ctx, "acme", RealmRole{Name: "admin"})
	if err != nil || len(children) != 1 || children[0].ID != "r1" {
		t.Fatalf("realm children = %+v, %v", children, err)
	}
	if children, err := client.InventoryRoleChildren(ctx, "acme", RealmRole{Name: "editor", ClientRole: true, ContainerID: "app-id"}); err != nil || len(children) != 0 {
		t.Fatalf("client children = %+v, %v", children, err)
	}
	if enabled, err := client.InventoryOrganizationsEnabled(ctx, "acme"); err != nil || !enabled {
		t.Fatalf("enabled = %v, %v", enabled, err)
	}
	if _, err := client.InventoryOrganizationsEnabled(ctx, "other"); err == nil {
		t.Fatal("unreadable realm accepted")
	}
}

func TestInventoryPolicyWithChildren(t *testing.T) {
	key := "GET " + invBase + "/policy/p1/associatedPolicies"
	fake, client := newRouteFake(t, map[string]routeReply{key: {body: `[{"id":"c2"},{"id":"c1"}]`}})
	ctx := context.Background()
	policy, err := client.inventoryPolicyWithChildren(ctx, invBase, InventoryAuthorizationPolicy{ID: "p1"})
	if err != nil || strings.Join(policy.AssociatedPolicies, ",") != "c2,c1" {
		t.Fatalf("policy = %+v, %v", policy, err)
	}
	fake.routes[key] = routeReply{body: `[{"id":""}]`}
	if _, err := client.inventoryPolicyWithChildren(ctx, invBase, InventoryAuthorizationPolicy{ID: "p1"}); !errors.Is(err, ErrAuthorizationReadLimit) {
		t.Fatalf("anonymous child err = %v", err)
	}
	fake.routes[key] = routeReply{body: "[" + strings.TrimSuffix(strings.Repeat(`{"id":"c"},`, 1025), ",") + "]"}
	if _, err := client.inventoryPolicyWithChildren(ctx, invBase, InventoryAuthorizationPolicy{ID: "p1"}); !errors.Is(err, ErrAuthorizationReadLimit) {
		t.Fatalf("oversized children err = %v", err)
	}
	if _, err := client.inventoryPolicyWithChildren(ctx, invBase, InventoryAuthorizationPolicy{ID: "absent"}); err == nil {
		t.Fatal("unreadable children accepted")
	}
}

// invGraphServer answers every authorization collection read; overrides are
// keyed by escaped path and returned on the first page only.
func invGraphServer(t *testing.T, overrides map[string]string) *Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == orgProbeTokenPath {
			_, _ = w.Write([]byte(`{"access_token":"token","expires_in":60}`))
			return
		}
		if body, ok := overrides[r.URL.EscapedPath()]; ok && r.URL.Query().Get("first") == "0" {
			_, _ = w.Write([]byte(body))
			return
		}
		_, _ = w.Write([]byte(`[]`))
	}))
	t.Cleanup(server.Close)
	return New(server.URL, "client", "secret", WithInsecureHTTP())
}

func TestInventoryAuthorizationBounds(t *testing.T) {
	ctx := context.Background()
	graph, err := invGraphServer(t, nil).InventoryAuthorization(ctx, "acme", "rs-id")
	if err != nil || len(graph.Scopes)+len(graph.Resources)+len(graph.Policies)+len(graph.Permissions) != 0 {
		t.Fatalf("empty graph = %+v, %v", graph, err)
	}
	two := `[{"id":"a","name":"a"},{"id":"b","name":"b"}]`
	for name, path := range map[string]string{
		"scopes":    invBase + "/scope",
		"resources": invBase + "/resource",
	} {
		if _, err := invGraphServer(t, map[string]string{path: two}).inventoryAuthorization(ctx, "acme", "rs-id", 1, 1, 1); !errors.Is(err, ErrAuthorizationReadLimit) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	policies := `[{"id":"p1","name":"p1","type":"js"},{"id":"p2","name":"p2","type":"js"}]`
	if _, err := invGraphServer(t, map[string]string{invBase + "/policy": policies}).inventoryAuthorization(ctx, "acme", "rs-id", 1, 1, 1); !errors.Is(err, ErrAuthorizationReadLimit) {
		t.Fatalf("policy limit err = %v", err)
	}
	graph, err = invGraphServer(t, map[string]string{invBase + "/policy": policies}).inventoryAuthorization(ctx, "acme", "rs-id", 1, 2, 1)
	if err != nil || len(graph.Policies) != 2 {
		t.Fatalf("policies = %+v, %v", graph.Policies, err)
	}
	if _, err := invGraphServer(t, map[string]string{invBase + "/policy": `[{"id":"p1","name":"p1"}]`}).InventoryAuthorization(ctx, "acme", "rs-id"); !errors.Is(err, ErrAuthorizationReadLimit) {
		t.Fatalf("untyped policy err = %v", err)
	}
}
