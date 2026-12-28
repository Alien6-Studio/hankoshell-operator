package keycloak_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
)

func TestEnsureIdentityProviderIsIdempotentAndCorrectsDeclaredDrift(t *testing.T) {
	providers := []keycloak.IdentityProvider{}
	creates := 0
	updates := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/realms/master/protocol/openid-connect/token":
			_, _ = w.Write([]byte(`{"access_token":"token","expires_in":60}`))
		case r.Method == http.MethodGet && r.URL.Path == "/admin/realms/alien6/identity-provider/instances":
			_ = json.NewEncoder(w).Encode(providers)
		case r.Method == http.MethodPost && r.URL.Path == "/admin/realms/alien6/identity-provider/instances":
			var provider keycloak.IdentityProvider
			if err := json.NewDecoder(r.Body).Decode(&provider); err != nil {
				t.Fatalf("decode create: %v", err)
			}
			providers = append(providers, provider)
			creates++
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPut && r.URL.Path == "/admin/realms/alien6/identity-provider/instances/entra":
			if err := json.NewDecoder(r.Body).Decode(&providers[0]); err != nil {
				t.Fatalf("decode update: %v", err)
			}
			updates++
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := keycloak.New(server.URL, "client", "secret", keycloak.WithInsecureHTTP())
	desired := keycloak.IdentityProvider{
		Alias: "entra", DisplayName: "Microsoft Entra ID", ProviderID: "oidc", Enabled: true, TrustEmail: true,
		Config: map[string]string{"clientId": "hanko", "issuer": "https://login.microsoftonline.com/tenant/v2.0"},
	}
	if _, err := client.EnsureIdentityProvider(context.Background(), "alien6", desired); err != nil {
		t.Fatalf("first ensure: %v", err)
	}
	if _, err := client.EnsureIdentityProvider(context.Background(), "alien6", desired); err != nil {
		t.Fatalf("idempotent ensure: %v", err)
	}
	if creates != 1 || updates != 0 {
		t.Fatalf("after stable ensure creates=%d updates=%d, want 1/0", creates, updates)
	}

	providers[0].Config["issuer"] = "https://drift.invalid"
	providers[0].Config["opaqueProviderDefault"] = "preserved"
	if _, err := client.EnsureIdentityProvider(context.Background(), "alien6", desired); err != nil {
		t.Fatalf("drift ensure: %v", err)
	}
	if updates != 1 || providers[0].Config["issuer"] != desired.Config["issuer"] || providers[0].Config["opaqueProviderDefault"] != "preserved" {
		t.Fatalf("drift update=%d provider=%+v", updates, providers[0])
	}
}

// Keycloak never returns a stored secret, so only the caller can tell whether
// the declared one was already applied.
func TestEnsureIdentityProviderWritesAMaskedSecretOnlyWhenItChanged(t *testing.T) {
	const mask = "**********"
	stored := keycloak.IdentityProvider{}
	updates, written := 0, ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/realms/master/protocol/openid-connect/token":
			_, _ = w.Write([]byte(`{"access_token":"token","expires_in":60}`))
		case r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode([]keycloak.IdentityProvider{stored})
		case r.Method == http.MethodPut:
			if err := json.NewDecoder(r.Body).Decode(&stored); err != nil {
				t.Errorf("decode update: %v", err)
			}
			updates++
			written = stored.Config["clientSecret"]
			stored.Config["clientSecret"] = mask
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := keycloak.New(server.URL, "client", "secret", keycloak.WithInsecureHTTP())
	desired := func(secret string, applied bool) keycloak.IdentityProvider {
		return keycloak.IdentityProvider{Alias: "entra", ProviderID: "oidc", Enabled: true, SecretApplied: applied,
			Config: map[string]string{"clientId": "hanko", "clientSecret": secret}}
	}
	stored = desired(mask, false)
	steps := []struct {
		name    string
		desired keycloak.IdentityProvider
		drift   bool
		updates int
		written string
	}{
		{name: "never applied", desired: desired("first", false), updates: 1, written: "first"},
		{name: "already applied", desired: desired("first", true), updates: 1, written: "first"},
		{name: "rotated", desired: desired("second", false), updates: 2, written: "second"},
		{name: "drift keeps the secret", desired: desired("second", true), drift: true, updates: 3, written: "second"},
	}
	for _, step := range steps {
		if step.drift {
			stored.Config["clientId"] = "drifted"
		}
		if _, err := client.EnsureIdentityProvider(context.Background(), "alien6", step.desired); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if updates != step.updates || written != step.written || stored.Config["clientId"] != "hanko" {
			t.Fatalf("%s: updates=%d want %d, secret matches=%t, clientId=%q", step.name, updates, step.updates, written == step.written, stored.Config["clientId"])
		}
	}
}

func TestDeleteIdentityProviderAcceptsMissingProvider(t *testing.T) {
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/realms/master/protocol/openid-connect/token" {
			_, _ = w.Write([]byte(`{"access_token":"token","expires_in":60}`))
			return
		}
		paths = append(paths, r.URL.Path)
		if strings.HasSuffix(r.URL.Path, "/missing") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(keycloak.IdentityProvider{Alias: "entra", ProviderID: "oidc"})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	client := keycloak.New(server.URL, "client", "secret", keycloak.WithInsecureHTTP())
	if err := client.DeleteIdentityProvider(context.Background(), "alien6", "entra"); err != nil {
		t.Fatalf("delete existing: %v", err)
	}
	if err := client.DeleteIdentityProvider(context.Background(), "alien6", "missing"); err != nil {
		t.Fatalf("delete missing: %v", err)
	}
	if len(paths) != 3 {
		t.Fatalf("delete paths = %v", paths)
	}
}

func TestGenericBrokerPathsPreserveIndependentWorkloadTrust(t *testing.T) {
	for _, marker := range []string{keycloak.WorkloadTrustOwnerKey, keycloak.WorkloadTrustJournalKey} {
		t.Run(marker, func(t *testing.T) {
			writes := 0
			provider := keycloak.IdentityProvider{Alias: "cluster", ProviderID: "kubernetes", Enabled: true, Config: map[string]string{marker: "", "issuer": "https://current.example.test"}}
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/realms/master/protocol/openid-connect/token" {
					_, _ = w.Write([]byte(`{"access_token":"fixture-token","expires_in":300}`))
					return
				}
				if r.Method != http.MethodGet {
					writes++
					w.WriteHeader(http.StatusNoContent)
					return
				}
				if strings.HasSuffix(r.URL.Path, "/cluster") {
					_ = json.NewEncoder(w).Encode(provider)
				} else {
					_ = json.NewEncoder(w).Encode([]keycloak.IdentityProvider{provider})
				}
			}))
			defer s.Close()
			c := keycloak.New(s.URL, "generic", "credential", keycloak.WithInsecureHTTP())
			if _, err := c.EnsureIdentityProvider(context.Background(), "managed", keycloak.IdentityProvider{Alias: "cluster", ProviderID: "oidc", Enabled: false}); err == nil {
				t.Fatal("opaque writer accepted reserved native trust")
			}
			if _, err := c.EnsureIdentityProvider(context.Background(), "managed", provider); err == nil {
				t.Fatal("opaque writer accepted desired trust marker")
			}
			if err := c.DeleteIdentityProvider(context.Background(), "managed", "cluster"); err == nil {
				t.Fatal("stale alias cleanup accepted reserved trust")
			}
			flag := true
			if err := c.ConfigureIdentityProviderTrust(context.Background(), "managed", &flag, &flag); err != nil {
				t.Fatal(err)
			}
			if writes != 0 {
				t.Fatal("generic broker path mutated an independent workload trust")
			}
		})
	}
}
