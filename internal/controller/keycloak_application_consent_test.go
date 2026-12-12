//go:build keycloak_integration

package controller_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Alien6-Studio/hankoshell-operator/internal/adoption"
	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
)

func TestRealKeycloakApplicationConsent(t *testing.T) {
	f := newKeycloakFixture(t)
	const callback = "https://example.test/consumer/callback"
	const realm = "managed"
	const app = "interactive-reporting"
	const owner = "fixture-reporting-owner"
	const sibling = "other-application"
	for _, name := range []string{app, sibling} {
		f.admin(http.MethodPost, "/admin/realms/managed/clients", map[string]any{
			"clientId": name, "protocol": "openid-connect", "enabled": true, "publicClient": true, "standardFlowEnabled": true,
			"fullScopeAllowed": false, "directAccessGrantsEnabled": false, "redirectUris": []string{callback},
			"attributes": map[string]string{adoption.ApplicationOwnerKey: owner + "-" + name, "pkce.code.challenge.method": "S256"},
		}, nil)
	}
	scopes := []keycloak.ConsentScope{{Name: "report:read", Text: "Read reports"}, {Name: "report:create", Text: "Create reports"}, {Name: "project:read", Text: "Read projects"}, {Name: "project:create", Text: "Create projects"}}
	var names []string
	for _, scope := range scopes {
		names = append(names, scope.Name)
	}
	combined := strings.Join(names, " ")
	verify := func(context.Context) error { return nil }
	run := func(scopes []keycloak.ConsentScope) error {
		return f.kc.ReconcileApplicationConsent(context.Background(), realm, "fixture-realm", app, owner+"-"+app, scopes, verify)
	}
	probe := func(clientID, requested, want string) {
		q := url.Values{"client_id": {clientID}, "response_type": {"code"}, "scope": {"openid " + requested},
			"redirect_uri": {callback}, "prompt": {"none"}, "state": {"local-probe"},
			"code_challenge_method": {"S256"}, "code_challenge": {strings.Repeat("a", 43)}}
		req, err := http.NewRequest(http.MethodGet, f.baseURL+"/realms/managed/protocol/openid-connect/auth?"+q.Encode(), nil)
		f.requireNoError(err)
		httpClient := *f.http
		httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		res, err := httpClient.Do(req)
		f.requireNoError(err)
		res.Body.Close()
		loc, err := res.Location()
		f.requireNoError(err)
		fixtureEqual(t, "callback host", loc.Host, "example.test")
		fixtureEqual(t, "state", loc.Query().Get("state"), "local-probe")
		fixtureEqual(t, "authorization result", loc.Query().Get("error"), want)
	}
	probe(app, combined, "invalid_scope")
	original := f.client(realm, sibling)
	for i := 0; i < 2; i++ {
		f.requireNoError(run(scopes))
	}
	for _, requested := range append(names, combined) {
		probe(app, requested, "login_required")
		probe(sibling, requested, "invalid_scope")
	}
	fixtureEqual(t, "sibling client unchanged", f.client(realm, sibling), original)
	fixtureEqual(t, "native consent", f.client(realm, app)["consentRequired"], true)
	f.requireNoError(run(nil))
	probe(app, combined, "invalid_scope")
	fixtureEqual(t, "existing consent policy preserved on revocation", f.client(realm, app)["consentRequired"], true)
}
