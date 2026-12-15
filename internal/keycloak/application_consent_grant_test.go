package keycloak

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Alien6-Studio/hankoshell-operator/internal/adoption"
)

const (
	consentApp    = "/admin/realms/acme/clients/app-id"
	consentScopes = "/admin/realms/acme/client-scopes"
)

// consentFake keeps the consent flag and the optional attachment of one
// client so the grant can be confirmed by a later read.
type consentFake struct {
	consent, attached bool
	puts              []string
}

func (f *consentFake) serve(t *testing.T) *Client {
	t.Helper()
	definition := `{"id":"s1","name":"report:read","protocol":"openid-connect","attributes":{"` + consentRealmOwner + `":"realm-uid","` +
		consentClientOwner + `":"app","include.in.token.scope":"true","display.on.consent.screen":"true","consent.screen.text":"Read reports"}}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == orgProbeTokenPath {
			_, _ = w.Write([]byte(`{"access_token":"token","expires_in":60}`))
			return
		}
		if r.Method == http.MethodPut {
			f.puts = append(f.puts, r.URL.EscapedPath())
			switch r.URL.EscapedPath() {
			case consentApp:
				f.consent = true
			case consentApp + "/optional-client-scopes/s1":
				f.attached = true
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		switch r.URL.EscapedPath() {
		case "/admin/realms/acme/clients":
			_, _ = w.Write([]byte(`[{"id":"app-id","clientId":"app"}]`))
		case consentApp:
			consent := "false"
			if f.consent {
				consent = "true"
			}
			_, _ = w.Write([]byte(`{"id":"app-id","clientId":"app","protocol":"openid-connect","standardFlowEnabled":true,"consentRequired":` + consent +
				`,"attributes":{"` + adoption.ApplicationOwnerKey + `":"app-uid"}}`))
		case consentApp + "/optional-client-scopes":
			if f.attached {
				_, _ = w.Write([]byte(`[{"id":"s1","name":"report:read"}]`))
				return
			}
			_, _ = w.Write([]byte(`[]`))
		case consentScopes:
			_, _ = w.Write([]byte(`[{"id":"s1","name":"report:read"}]`))
		case consentScopes + "/s1":
			_, _ = w.Write([]byte(definition))
		case consentScopes + "/s1/scope-mappings":
			_, _ = w.Write([]byte(`{}`))
		default:
			_, _ = w.Write([]byte(`[]`))
		}
	}))
	t.Cleanup(server.Close)
	return New(server.URL, "client", "secret", WithInsecureHTTP())
}

func TestReconcileApplicationConsentGrantsExistingDefinition(t *testing.T) {
	fake := &consentFake{}
	verify := func(context.Context) error { return nil }
	want := []ConsentScope{{Name: "report:read", Text: "Read reports"}}
	if err := fake.serve(t).ReconcileApplicationConsent(context.Background(), "acme", "realm-uid", "app", "app-uid", want, verify); err != nil {
		t.Fatal(err)
	}
	if !fake.consent || !fake.attached || len(fake.puts) != 2 {
		t.Fatalf("puts = %v", fake.puts)
	}
}

func TestReconcileApplicationConsentRefusals(t *testing.T) {
	ctx := context.Background()
	verify := func(context.Context) error { return nil }
	scope := ConsentScope{Name: "report:read", Text: "Read reports"}
	client := (&consentFake{}).serve(t)
	for name, want := range map[string][]ConsentScope{
		"duplicate": {scope, scope},
		"invalid":   {{Name: "report", Text: "Read"}},
	} {
		if err := client.ReconcileApplicationConsent(ctx, "acme", "realm-uid", "app", "app-uid", want, verify); !errors.Is(err, ErrApplicationPrecondition) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	calls := 0
	failing := func(context.Context) error {
		if calls++; calls > 1 {
			return errors.New("target changed")
		}
		return nil
	}
	if err := client.ReconcileApplicationConsent(ctx, "acme", "realm-uid", "app", "app-uid", []ConsentScope{scope}, failing); err == nil {
		t.Fatal("changed target accepted")
	}
	if err := client.ReconcileApplicationConsent(ctx, "acme", "realm-uid", "app", "other-uid", []ConsentScope{scope}, verify); !errors.Is(err, ErrApplicationPrecondition) {
		t.Fatalf("foreign client err = %v", err)
	}
}
