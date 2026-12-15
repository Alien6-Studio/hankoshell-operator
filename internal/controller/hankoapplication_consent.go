package controller

import (
	"context"
	"fmt"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const oauthConsentReady = "OAuthConsentReady"

func authorizedConsent(app *api.HankoApplication, realm *api.HankoRealm) ([]keycloak.ConsentScope, bool) {
	policy := app.Spec.OAuthConsent
	if policy == nil {
		return nil, true
	}
	if !policy.Required || len(policy.OptionalScopes) == 0 || len(policy.OptionalScopes) > 16 {
		return nil, false
	}
	allowed := map[string]api.RealmOAuthConsentScope{}
	for _, rule := range realm.Spec.OAuthConsentScopes {
		if _, duplicate := allowed[rule.Name]; duplicate {
			return nil, false
		}
		allowed[rule.Name] = rule
	}
	var result []keycloak.ConsentScope
	seen := map[string]bool{}
	valid := true
	for _, s := range policy.OptionalScopes {
		rule, ok := allowed[s.Name]
		scope := keycloak.ConsentScope{Name: s.Name, Text: s.ConsentText}
		if !ok || rule.ClientID != app.Spec.ClientID || rule.ConsentText != s.ConsentText || seen[s.Name] || !keycloak.ValidConsentScope(scope) {
			valid = false
			continue
		}
		seen[s.Name] = true
		result = append(result, scope)
	}
	return result, valid
}

func (r *HankoApplicationReconciler) reconcileOAuthConsent(ctx context.Context, app *api.HankoApplication, kc *keycloak.Client, guard func(context.Context) error) error {
	prior := meta.FindStatusCondition(app.Status.Conditions, oauthConsentReady)
	if app.Spec.OAuthConsent == nil && prior == nil {
		return nil
	}
	reader := r.OwnershipReader
	if reader == nil {
		reader = r.Client
	}
	key := client.ObjectKey{Namespace: app.Namespace, Name: app.Spec.RealmRef}
	var realm api.HankoRealm
	if err := reader.Get(ctx, key, &realm); err != nil {
		return err
	}
	verify := r.oauthConsentVerifier(app, kc, reader, key, &realm, guard)
	if err := verify(ctx); err != nil {
		return err
	}
	want, approved := authorizedConsent(app, &realm)
	if !approved {
		// Refuse partial requests. Revoke any previously managed optional grants.
		want = nil
	}
	err := kc.ReconcileApplicationConsent(ctx, key.Name, string(realm.UID), app.Spec.ClientID, string(app.UID), want, verify)
	if err == nil && !approved {
		err = fmt.Errorf("realm has not approved the requested consent scopes")
	}
	return recordOAuthConsentOutcome(app, err)
}

// oauthConsentVerifier re-proves, before each provider write, that the realm
// and the application still carry the authority the reconciliation started from.
func (r *HankoApplicationReconciler) oauthConsentVerifier(app *api.HankoApplication, kc *keycloak.Client, reader client.Reader, key client.ObjectKey, realm *api.HankoRealm, guard func(context.Context) error) func(context.Context) error {
	realmUID := realm.UID
	return func(ctx context.Context) error {
		if err := guard(ctx); err != nil {
			return err
		}
		var current api.HankoRealm
		if err := reader.Get(ctx, key, &current); err != nil {
			return err
		}
		_, imported := current.Labels[importedByLabel]
		if imported || realmUID == "" || current.UID != realmUID || current.Generation != realm.Generation || !current.DeletionTimestamp.IsZero() ||
			kcForObject(r.Pool, realm.Namespace, current.Labels) != kc {
			return fmt.Errorf("realm authority changed")
		}
		var currentApp api.HankoApplication
		if err := reader.Get(ctx, client.ObjectKeyFromObject(app), &currentApp); err != nil {
			return err
		}
		if currentApp.UID != app.UID || currentApp.Generation != app.Generation || effectiveMode(&currentApp) != ModeManage || !currentApp.DeletionTimestamp.IsZero() {
			return fmt.Errorf("application authority changed")
		}
		return nil
	}
}

// recordOAuthConsentOutcome records the consent condition for the provider
// outcome and returns that outcome unchanged.
func recordOAuthConsentOutcome(app *api.HankoApplication, err error) error {
	if err != nil {
		meta.SetStatusCondition(&app.Status.Conditions, metav1.Condition{Type: oauthConsentReady, Status: metav1.ConditionFalse, ObservedGeneration: app.Generation, Reason: "Unconfirmed", Message: "Delegated OAuth consent was not confirmed."})
		return err
	}
	if app.Spec.OAuthConsent == nil {
		meta.RemoveStatusCondition(&app.Status.Conditions, oauthConsentReady)
		return nil
	}
	meta.SetStatusCondition(&app.Status.Conditions, metav1.Condition{Type: oauthConsentReady, Status: metav1.ConditionTrue, ObservedGeneration: app.Generation, Reason: "Verified", Message: "Optional scopes and user consent verified at the identity provider."})
	return nil
}
