package controller

import (
	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"testing"
)

func TestRealmApprovalBoundsApplicationConsent(t *testing.T) {
	scope := api.OAuthConsentScope{Name: "report:read", ConsentText: "Read reports"}
	app := &api.HankoApplication{Spec: api.HankoApplicationSpec{ClientID: "reporting", OAuthConsent: &api.ApplicationOAuthConsent{Required: true, OptionalScopes: []api.OAuthConsentScope{scope}}}}
	realm := &api.HankoRealm{}
	check := func(allowed bool) {
		t.Helper()
		wanted, ok := authorizedConsent(app, realm)
		if ok != allowed || (len(wanted) == 1) != allowed {
			t.Fatalf("expected approval %t, got %v %t", allowed, wanted, ok)
		}
	}
	check(false)
	realm.Spec.OAuthConsentScopes = []api.RealmOAuthConsentScope{{OAuthConsentScope: scope, ClientID: "other"}}
	check(false)
	realm.Spec.OAuthConsentScopes[0].ClientID = "reporting"
	check(true)
	realm.Spec.OAuthConsentScopes[0].ConsentText = "Read something else"
	check(false)
	realm.Spec.OAuthConsentScopes[0].ConsentText = scope.ConsentText
	app.Spec.OAuthConsent.Required = false
	check(false)
}
