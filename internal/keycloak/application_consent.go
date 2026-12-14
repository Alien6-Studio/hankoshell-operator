package keycloak

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Alien6-Studio/hankoshell-operator/internal/adoption"
)

// ConsentScope is a user-visible permission without claims, mappers or roles.
type ConsentScope struct{ Name, Text string }

const consentRealmOwner = "hanko.sh/oauth-consent-realm-uid"
const consentClientOwner = "hanko.sh/oauth-consent-client"

var consentScopeName = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,62}:[a-z][a-z0-9._-]{0,62}$`)

// ValidConsentScope validates a custom scope name and a plain-text consent label.
func ValidConsentScope(s ConsentScope) bool {
	return consentScopeName.MatchString(s.Name) && strings.TrimSpace(s.Text) != "" && utf8.RuneCountInString(s.Text) <= 160 &&
		!strings.ContainsAny(s.Text, "<>&${}") && strings.IndexFunc(s.Text, unicode.IsControl) < 0
}

type consentDefinition struct {
	oauthClientScope
	Attributes map[string]string `json:"attributes"`
}

type applicationConsent struct {
	c                         *Client
	realm, realmUID, clientID string
	clientPath, scopePath     string
	guard                     func(context.Context) error
}

func (a applicationConsent) definition(ctx context.Context, id string) (consentDefinition, error) {
	var d consentDefinition
	if !validOAuthScopeID(id) {
		return d, ErrApplicationPrecondition
	}
	err := a.c.get(ctx, a.scopePath+"/"+url.PathEscape(id), &d)
	if err == nil && d.ID != id {
		err = ErrApplicationPrecondition
	}
	return d, err
}

func (a applicationConsent) owned(d consentDefinition) bool {
	return d.Attributes[consentRealmOwner] == a.realmUID && d.Attributes[consentClientOwner] == a.clientID
}

func (a applicationConsent) verifyDefinition(ctx context.Context, d consentDefinition, want ConsentScope) error {
	if !a.owned(d) || d.Name != want.Name || d.Protocol != openIDConnectProtocol ||
		d.Attributes["include.in.token.scope"] != "true" || d.Attributes["display.on.consent.screen"] != "true" ||
		d.Attributes["consent.screen.text"] != want.Text {
		return ErrApplicationPrecondition
	}
	path := a.scopePath + "/" + url.PathEscape(d.ID)
	var mappers []map[string]any
	if err := a.c.get(ctx, path+"/protocol-mappers/models", &mappers); err != nil {
		return err
	}
	var mappings map[string]any
	if err := a.c.get(ctx, path+"/scope-mappings", &mappings); err != nil {
		return err
	}
	if len(mappers) != 0 || len(mappings) != 0 {
		return fmt.Errorf("consent definition contains protocol or role mappings")
	}
	return nil
}

func (a applicationConsent) scopeInventory(ctx context.Context) (map[string]oauthClientScope, error) {
	var defs []oauthClientScope
	if err := a.c.get(ctx, a.scopePath, &defs); err != nil {
		return nil, err
	}
	if len(defs) > 4096 {
		return nil, ErrApplicationPrecondition
	}
	found := make(map[string]oauthClientScope, len(defs))
	for _, d := range defs {
		if _, duplicate := found[d.Name]; duplicate || !validOAuthScopeID(d.ID) {
			return nil, ErrApplicationPrecondition
		}
		found[d.Name] = d
	}
	return found, nil
}

func (a applicationConsent) ensureDefinition(ctx context.Context, want ConsentScope, inv map[string]oauthClientScope) (consentDefinition, error) {
	found, exists := inv[want.Name]
	if !exists {
		if err := a.guard(ctx); err != nil {
			return consentDefinition{}, err
		}
		doc := map[string]any{"name": want.Name, "protocol": openIDConnectProtocol, "attributes": map[string]string{
			consentRealmOwner: a.realmUID, consentClientOwner: a.clientID, "include.in.token.scope": "true",
			"display.on.consent.screen": "true", "consent.screen.text": want.Text,
		}}
		if _, err := a.c.postJSONExpect(ctx, a.scopePath, doc, http.StatusCreated, http.StatusConflict); err != nil {
			return consentDefinition{}, err
		}
		after, err := a.scopeInventory(ctx)
		if err != nil {
			return consentDefinition{}, err
		}
		found = after[want.Name]
	}
	d, err := a.definition(ctx, found.ID)
	if err != nil {
		return d, err
	}
	return d, a.verifyDefinition(ctx, d, want)
}

func (a applicationConsent) forbidInherited(ctx context.Context, desired map[string]string) error {
	for _, path := range []string{adminRealmsPath + url.PathEscape(a.realm) + "/default-default-client-scopes",
		adminRealmsPath + url.PathEscape(a.realm) + "/default-optional-client-scopes", a.clientPath + "/default-client-scopes"} {
		var scopes []oauthClientScope
		if err := a.c.get(ctx, path, &scopes); err != nil {
			return err
		}
		for _, s := range scopes {
			if _, exists := desired[s.Name]; exists {
				return fmt.Errorf("consent scope is inherited")
			}
		}
	}
	return nil
}

func consentClientMatches(app *Application, uid string) bool {
	return ApplicationOwned(app, uid) && app.Protocol == openIDConnectProtocol && app.StandardFlowEnabled &&
		!app.ServiceAccountsEnabled && !app.DirectAccessGrantsEnabled && !app.ImplicitFlowEnabled && app.Attributes[adoption.ReceiptKey] == ""
}

func (a applicationConsent) revokeRemoved(ctx context.Context, attached []oauthClientScope, desired map[string]string) error {
	for _, scope := range attached {
		if desired[scope.Name] != "" || !consentScopeName.MatchString(scope.Name) {
			continue
		}
		d, err := a.definition(ctx, scope.ID)
		if err != nil {
			return err
		}
		if a.owned(d) {
			if err := a.detach(ctx, scope.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

func (a applicationConsent) detach(ctx context.Context, id string) error {
	if err := a.guard(ctx); err != nil {
		return err
	}
	return a.c.deleteMapper(ctx, a.clientPath+"/optional-client-scopes/"+url.PathEscape(id))
}

func (a applicationConsent) preflight(ctx context.Context, want []ConsentScope, inv map[string]oauthClientScope, attached []oauthClientScope) error {
	for _, req := range want {
		d, exists := inv[req.Name]
		if !exists {
			continue
		}
		current, err := a.definition(ctx, d.ID)
		if err != nil {
			return err
		}
		if err = a.verifyDefinition(ctx, current, req); err != nil {
			if a.owned(current) && hasConsentAttachment(attached, d.ID, d.Name) {
				if detachErr := a.detach(ctx, d.ID); detachErr != nil {
					return detachErr
				}
			}
			return err
		}
	}
	return nil
}

func hasConsentAttachment(scopes []oauthClientScope, id, name string) bool {
	return slices.ContainsFunc(scopes, func(s oauthClientScope) bool { return s.ID == id && s.Name == name })
}

func (a applicationConsent) grant(ctx context.Context, app *Application, want []ConsentScope, attached []oauthClientScope) error {
	inv, err := a.scopeInventory(ctx)
	if err != nil {
		return err
	}
	if err = a.preflight(ctx, want, inv, attached); err != nil {
		return err
	}
	if !app.ConsentRequired {
		if err = a.guard(ctx); err != nil {
			return err
		}
		if err = a.c.putJSON(ctx, a.clientPath, map[string]bool{"consentRequired": true}); err != nil {
			return err
		}
	}
	for _, s := range want {
		if err = a.attachScope(ctx, s, inv, attached); err != nil {
			return err
		}
	}
	return nil
}

func (a applicationConsent) attachScope(ctx context.Context, s ConsentScope, inv map[string]oauthClientScope, attached []oauthClientScope) error {
	d, err := a.ensureDefinition(ctx, s, inv)
	if err != nil {
		return err
	}
	if hasConsentAttachment(attached, d.ID, d.Name) {
		return nil
	}
	if err = a.guard(ctx); err != nil {
		return err
	}
	return a.c.putJSON(ctx, a.clientPath+"/optional-client-scopes/"+url.PathEscape(d.ID), nil)
}

func (a applicationConsent) confirm(ctx context.Context, desired map[string]string) error {
	now, err := a.c.readOAuthScopeAttachments(ctx, a.clientPath, "optional")
	if err != nil {
		return err
	}
	seen := 0
	for _, s := range now {
		if !consentScopeName.MatchString(s.Name) {
			continue
		}
		d, err := a.definition(ctx, s.ID)
		if err != nil {
			return err
		}
		label, wanted := desired[s.Name]
		if !wanted && !a.owned(d) {
			continue
		}
		if !wanted {
			return ErrApplicationPrecondition
		}
		if err = a.verifyDefinition(ctx, d, ConsentScope{s.Name, label}); err != nil {
			return err
		}
		seen++
	}
	if seen != len(desired) {
		return ErrApplicationPrecondition
	}
	return a.confirmClient(ctx, desired)
}

func (a applicationConsent) confirmClient(ctx context.Context, desired map[string]string) error {
	if len(desired) > 0 {
		if err := a.forbidInherited(ctx, desired); err != nil {
			return err
		}
		end, err := a.c.GetApplication(ctx, a.realm, a.clientID)
		if err != nil {
			return err
		}
		if end == nil || !end.ConsentRequired {
			return ErrApplicationPrecondition
		}
	}
	return a.guard(ctx)
}

// ReconcileApplicationConsent manages only realm-approved, client-owned optional
// attachments. Shared and provider-defined scopes retain their native ownership.
func (c *Client) ReconcileApplicationConsent(ctx context.Context, realm, realmUID, clientID, appUID string, want []ConsentScope, verify func(context.Context) error) error {
	if realmUID == "" || appUID == "" || verify == nil || len(want) > 16 {
		return ErrApplicationPrecondition
	}
	desired, ok := desiredConsentScopes(want)
	if !ok {
		return ErrApplicationPrecondition
	}
	if err := verify(ctx); err != nil {
		return err
	}
	app, err := c.GetApplication(ctx, realm, clientID)
	if err != nil {
		return err
	}
	if !consentClientMatches(app, appUID) {
		return ErrApplicationPrecondition
	}
	a := applicationConsent{c: c, realm: realm, realmUID: realmUID, clientID: clientID,
		clientPath: applicationPath(realm, app.ID), scopePath: adminRealmsPath + url.PathEscape(realm) + "/client-scopes"}
	a.guard = func(ctx context.Context) error {
		if err := verify(ctx); err != nil {
			return err
		}
		actual, err := c.GetApplication(ctx, realm, clientID)
		if err != nil {
			return err
		}
		if !consentClientMatches(actual, appUID) || actual.ID != app.ID {
			return ErrApplicationPrecondition
		}
		return nil
	}
	return a.reconcile(ctx, app, want, desired)
}

func desiredConsentScopes(want []ConsentScope) (map[string]string, bool) {
	desired := map[string]string{}
	for _, s := range want {
		if !ValidConsentScope(s) || desired[s.Name] != "" {
			return nil, false
		}
		desired[s.Name] = s.Text
	}
	return desired, true
}

func (a applicationConsent) reconcile(ctx context.Context, app *Application, want []ConsentScope, desired map[string]string) error {
	attached, err := a.c.readOAuthScopeAttachments(ctx, a.clientPath, "optional")
	if err != nil {
		return err
	}
	if err = a.revokeRemoved(ctx, attached, desired); err != nil {
		return err
	}
	if len(want) > 0 {
		if err = a.forbidInherited(ctx, desired); err != nil {
			return err
		}
		if err = a.grant(ctx, app, want, attached); err != nil {
			return err
		}
	}
	return a.confirm(ctx, desired)
}
