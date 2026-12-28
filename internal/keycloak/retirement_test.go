package keycloak

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestDotSegmentsNeverMatchAnAdminRoute(t *testing.T) {
	for _, path := range []string{"/admin/realms/r/roles/..", "/admin/realms/r/roles/.", "/admin/realms/r/group-by-path/a/../b"} {
		for _, operation := range adminOperations {
			if matchAdminPath(operation.Path, path) {
				t.Fatalf("%s matched %s", path, operation.Path)
			}
		}
	}
}

func TestHolderReadsAreBounded(t *testing.T) {
	for query, allowed := range map[string]bool{
		"first=0&max=1": true, "first=0&max=101&briefRepresentation=true": true,
		"first=0&max=100": false, "first=0&max=1000": false, "first=100&max=101": false,
		"max=101": false, "first=0&max=101&search=name": false, "first=0&max=101&briefRepresentation=false": false,
	} {
		values, err := url.ParseQuery(query)
		if err != nil {
			t.Fatal(err)
		}
		if err := validateCleanupMembershipQuery(values); (err == nil) != allowed {
			t.Errorf("%s: allowed %t, got %v", query, allowed, err)
		}
	}
	for _, path := range []string{"/admin/realms/r/roles/a/users", "/admin/realms/r/roles/a/groups", "/admin/realms/r/groups/a/members"} {
		if !cleanupMembershipPath(path) {
			t.Errorf("%s reads holders without a bound", path)
		}
	}
}

func holderServer(t *testing.T, responses map[string]string) *Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/realms/master/protocol/openid-connect/token" {
			_, _ = w.Write([]byte(`{"access_token":"token","expires_in":300}`))
			return
		}
		response, found := responses[request.URL.Path]
		if !found || request.Method != http.MethodGet {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		if first := request.URL.Query().Get("first"); first != "" && first != "0" {
			response = "[]"
		}
		_, _ = w.Write([]byte(response))
	}))
	t.Cleanup(server.Close)
	return New(server.URL, "operator", "secret", WithInsecureHTTP())
}

func TestHolderCounts(t *testing.T) {
	many, err := json.Marshal(make([]struct{}, MaxReportedHolders+1))
	if err != nil {
		t.Fatal(err)
	}
	client := holderServer(t, map[string]string{
		"/admin/realms/r/groups/g/members": "[{},{}]",
		"/admin/realms/r/roles/a/users":    string(many),
		"/admin/realms/r/roles/a/groups":   "[]",
	})
	members, err := client.CountGroupMembers(t.Context(), "r", "g")
	if err != nil || members != (Holders{Count: 2}) {
		t.Fatalf("members: %+v, %v", members, err)
	}
	users, err := client.CountRealmRoleUsers(t.Context(), "r", "a")
	if err != nil || users != (Holders{Count: MaxReportedHolders, Truncated: true}) {
		t.Fatalf("users: %+v, %v", users, err)
	}
	groups, err := client.CountRealmRoleGroups(t.Context(), "r", "a")
	if err != nil || groups != (Holders{}) {
		t.Fatalf("groups: %+v, %v", groups, err)
	}
	if _, err := client.CountGroupMembers(t.Context(), "r", "missing"); err == nil {
		t.Fatal("an unreadable group was reported as unused")
	}
}

func TestCompositeParentCounts(t *testing.T) {
	complete := map[string]string{
		"/admin/realms/r/roles":                         `[{"id":"child","name":"child"},{"id":"p1","name":"p1","composite":true},{"id":"p2","name":"p2","composite":true}]`,
		"/admin/realms/r/clients":                       `[{"id":"c","clientId":"app"}]`,
		"/admin/realms/r/clients/c":                     `{"id":"c","clientId":"app"}`,
		"/admin/realms/r/clients/c/roles":               `[{"id":"cr","name":"cr","composite":true}]`,
		"/admin/realms/r/roles/p1/composites":           `[{"id":"child","name":"child"}]`,
		"/admin/realms/r/roles/p2/composites":           `[{"id":"other","name":"other"}]`,
		"/admin/realms/r/clients/c/roles/cr/composites": `[{"id":"child","name":"child"}]`,
	}
	role := RealmRole{ID: "child", Name: "child"}
	parents, err := holderServer(t, complete).CountCompositeParents(t.Context(), "r", role)
	if err != nil || parents != (Holders{Count: 2}) {
		t.Fatalf("parents: %+v, %v", parents, err)
	}
	for missing := range complete {
		partial := map[string]string{}
		for path, response := range complete {
			if path != missing {
				partial[path] = response
			}
		}
		if _, err := holderServer(t, partial).CountCompositeParents(t.Context(), "r", role); err == nil {
			t.Errorf("%s was unreadable but the count succeeded", missing)
		}
	}
}
