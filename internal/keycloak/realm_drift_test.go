package keycloak

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"
)

// storedRealmServer keeps what is written, like Keycloak does, and replaces a
// realm attribute map as a whole.
type storedRealmServer struct {
	stored map[string]map[string]any
	writes []string
	fail   bool
}

func newStoredRealmServer(t *testing.T, stored map[string]map[string]any) (*storedRealmServer, *Client) {
	t.Helper()
	fixture := &storedRealmServer{stored: stored}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/realms/master/protocol/openid-connect/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "token", "expires_in": 300})
			return
		}
		object, found := fixture.stored[request.URL.Path]
		if fixture.fail || !found {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			if request.Method != http.MethodGet {
				t.Errorf("write after a failed read: %s %s", request.Method, request.URL.Path)
			}
			return
		}
		switch request.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(object)
		case http.MethodPut:
			var payload map[string]any
			if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
				t.Errorf("decode write: %v", err)
			}
			maps.Copy(object, payload)
			fixture.writes = append(fixture.writes, request.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected request: %s %s", request.Method, request.URL.Path)
		}
	}))
	t.Cleanup(server.Close)
	return fixture, New(server.URL, "operator", "secret", WithInsecureHTTP())
}

func (fixture *storedRealmServer) expectWrites(t *testing.T, step string, want int) {
	t.Helper()
	if len(fixture.writes) != want {
		t.Fatalf("%s: writes = %v, want %d", step, fixture.writes, want)
	}
	fixture.writes = nil
}

func TestConvergedRealmIsNotWrittenAgain(t *testing.T) {
	const realmPath, eventsPath = "/admin/realms/acme", "/admin/realms/acme/events/config"
	fixture, client := newStoredRealmServer(t, map[string]map[string]any{
		realmPath:              {"realm": "acme", "attributes": map[string]any{"owner": "kept"}},
		eventsPath:             {"eventsEnabled": false, "eventsListeners": []any{}},
		"/admin/realms/master": {"realm": "master"},
	})
	enabled, days, adminDays := true, 30, 90
	spec := RealmSpec{
		DisplayName: "Acme", FrontendURL: "https://login.acme.example", PasswordPolicy: "length(14) and digits(1)",
		BruteForceProtected: true, FailureFactor: 4, WaitIncrementSeconds: 60,
		EventsEnabled: &enabled, AdminEventsEnabled: &enabled, AuditExportEnabled: &enabled,
		AuditRetentionDays: &days, AdminEventRetentionDays: &adminDays,
	}
	reconcile := func() {
		t.Helper()
		for name, call := range map[string]func() error{
			"realm":  func() error { return client.UpdateRealm(context.Background(), "acme", spec) },
			"events": func() error { return client.ConfigureRealmEvents(context.Background(), "acme", spec) },
			"master": func() error { return client.HardenMasterRealm(context.Background()) },
		} {
			if err := call(); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
	}

	reconcile()
	fixture.expectWrites(t, "first reconcile", 3)
	attributes, _ := fixture.stored[realmPath]["attributes"].(map[string]any)
	if attributes["owner"] != "kept" || attributes["frontendUrl"] != spec.FrontendURL || attributes["adminEventsExpiration"] != "7776000" {
		t.Fatalf("realm attributes = %#v", attributes)
	}

	reconcile()
	fixture.expectWrites(t, "second reconcile", 0)

	// Keycloak may return the policy in another order, and other settings are
	// not the operator's to correct.
	fixture.stored[realmPath]["passwordPolicy"] = "digits(1) and length(14)"
	fixture.stored[realmPath]["smtpServer"] = map[string]any{"host": "smtp.example"}
	attributes["owner"] = "changed elsewhere"
	reconcile()
	fixture.expectWrites(t, "unmanaged change", 0)

	fixture.stored[realmPath]["bruteForceProtected"] = false
	reconcile()
	fixture.expectWrites(t, "manual realm drift", 1)
	if fixture.stored[realmPath]["bruteForceProtected"] != true {
		t.Fatal("manual drift was not corrected")
	}
	if kept, _ := fixture.stored[realmPath]["attributes"].(map[string]any); kept["owner"] != "changed elsewhere" {
		t.Fatalf("correcting drift lost an unmanaged attribute: %#v", kept)
	}

	fixture.stored[eventsPath]["eventsEnabled"] = false
	reconcile()
	fixture.expectWrites(t, "manual event drift", 1)

	fixture.fail = true
	if err := client.UpdateRealm(context.Background(), "acme", spec); err == nil {
		t.Fatal("an unreadable realm must fail the reconcile")
	}
	fixture.expectWrites(t, "unreadable realm", 0)
}

func TestAdminEventRetentionIsUnmanagedByDefault(t *testing.T) {
	if attributes := managedRealmAttributes(RealmSpec{}); len(attributes) != 0 {
		t.Fatalf("an unset retention must not be managed: %#v", attributes)
	}
}
