package keycloak

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strings"
)

// IdentityProvider is the Keycloak representation of an upstream identity broker.
type IdentityProvider struct {
	InternalID                string            `json:"internalId,omitempty"`
	Alias                     string            `json:"alias"`
	DisplayName               string            `json:"displayName,omitempty"`
	ProviderID                string            `json:"providerId"`
	Enabled                   bool              `json:"enabled"`
	TrustEmail                bool              `json:"trustEmail"`
	StoreToken                bool              `json:"storeToken"`
	AddReadTokenRoleOnCreate  bool              `json:"addReadTokenRoleOnCreate"`
	LinkOnly                  bool              `json:"linkOnly"`
	FirstBrokerLoginFlowAlias string            `json:"firstBrokerLoginFlowAlias,omitempty"`
	PostBrokerLoginFlowAlias  string            `json:"postBrokerLoginFlowAlias,omitempty"`
	Config                    map[string]string `json:"config,omitempty"`

	// SecretApplied tells EnsureIdentityProvider that the declared client secret
	// is the one it last stored. Keycloak masks the stored value, so only the
	// caller can know this.
	SecretApplied bool `json:"-"`
}

// ListIdentityProviders returns every broker configured in a realm.
func (c *Client) ListIdentityProviders(ctx context.Context, realm string) ([]IdentityProvider, error) {
	var providers []IdentityProvider
	if err := c.get(ctx, identityProvidersPath(realm), &providers); err != nil {
		return nil, fmt.Errorf("list identity providers for realm %q: %w", realm, err)
	}
	return providers, nil
}

// EnsureIdentityProvider creates a broker or corrects the fields declared by
// HankoRealm. Opaque provider config returned by Keycloak is preserved so a
// provider upgrade cannot make the operator erase newly introduced defaults.
func (c *Client) EnsureIdentityProvider(ctx context.Context, realm string, desired IdentityProvider) (IdentityProvider, error) {
	if strings.TrimSpace(desired.Alias) == "" || strings.TrimSpace(desired.ProviderID) == "" {
		return IdentityProvider{}, fmt.Errorf("identity-provider alias and provider ID are required")
	}
	if workloadTrustReserved(desired.Config) {
		return IdentityProvider{}, ErrWorkloadTrustConflict
	}
	providers, err := c.ListIdentityProviders(ctx, realm)
	if err != nil {
		return IdentityProvider{}, err
	}
	current, found, err := findIdentityProvider(providers, desired.Alias)
	if err != nil {
		return IdentityProvider{}, err
	}
	if workloadTrustReserved(current.Config) {
		return IdentityProvider{}, ErrWorkloadTrustConflict
	}
	collectionPath := identityProvidersPath(realm)
	if !found {
		resp, _, requestErr := c.mapperRequest(ctx, http.MethodPost, collectionPath, desired)
		if requestErr != nil {
			return IdentityProvider{}, fmt.Errorf("create identity provider %q: %w", desired.Alias, requestErr)
		}
		if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusNoContent {
			return IdentityProvider{}, &StatusError{Code: resp.StatusCode}
		}
		return desired, nil
	}

	next := mergeIdentityProvider(current, desired)
	if identityProviderMatches(current, comparableIdentityProvider(current, next, desired.SecretApplied)) {
		return current, nil
	}
	providerPath := collectionPath + "/" + url.PathEscape(desired.Alias)
	if err := c.putJSON(ctx, providerPath, next); err != nil {
		return IdentityProvider{}, fmt.Errorf("update identity provider %q: %w", desired.Alias, err)
	}
	return next, nil
}

// DeleteIdentityProvider removes one explicitly owned broker. Missing brokers
// are already converged and do not fail cleanup.
func (c *Client) DeleteIdentityProvider(ctx context.Context, realm, alias string) error {
	if strings.TrimSpace(alias) == "" {
		return nil
	}
	providerPath := identityProvidersPath(realm) + "/" + url.PathEscape(alias)
	read, document, err := c.mapperRequest(ctx, http.MethodGet, providerPath, nil)
	if err != nil {
		return err
	}
	if read.StatusCode == http.StatusNotFound {
		return nil
	}
	if read.StatusCode != http.StatusOK {
		return ErrWorkloadTrustRead
	}
	var current IdentityProvider
	if json.Unmarshal(document, &current) != nil || current.Alias != alias {
		return ErrWorkloadTrustRead
	}
	if workloadTrustReserved(current.Config) {
		return ErrWorkloadTrustConflict
	}
	resp, _, err := c.mapperRequest(ctx, http.MethodDelete, providerPath, nil)
	if err != nil {
		return fmt.Errorf("delete identity provider %q: %w", alias, err)
	}
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotFound {
		return &StatusError{Code: resp.StatusCode}
	}
	return nil
}

// Opaque broker APIs must never acquire, overwrite or clean up the independently
// owned trust. Presence is sufficient to refuse; even a malformed marker cannot
// grant an alternative generic writer authority.
func workloadTrustReserved[V any](config map[string]V) bool {
	for _, key := range []string{WorkloadTrustOwnerKey, WorkloadTrustJournalKey} {
		if _, present := config[key]; present {
			return true
		}
	}
	return false
}

func identityProvidersPath(realm string) string {
	return "/admin/realms/" + url.PathEscape(realm) + "/identity-provider/instances"
}

func findIdentityProvider(providers []IdentityProvider, alias string) (IdentityProvider, bool, error) {
	var match IdentityProvider
	found := false
	for _, provider := range providers {
		if provider.Alias != alias {
			continue
		}
		if found {
			return IdentityProvider{}, false, fmt.Errorf("multiple identity providers with alias %q", alias)
		}
		match = provider
		found = true
	}
	return match, found, nil
}

func mergeIdentityProvider(current, desired IdentityProvider) IdentityProvider {
	next := current
	next.Alias = desired.Alias
	next.DisplayName = desired.DisplayName
	next.ProviderID = desired.ProviderID
	next.Enabled = desired.Enabled
	next.TrustEmail = desired.TrustEmail
	next.StoreToken = desired.StoreToken
	next.AddReadTokenRoleOnCreate = desired.AddReadTokenRoleOnCreate
	next.LinkOnly = desired.LinkOnly
	next.FirstBrokerLoginFlowAlias = desired.FirstBrokerLoginFlowAlias
	next.PostBrokerLoginFlowAlias = desired.PostBrokerLoginFlowAlias
	next.Config = maps.Clone(current.Config)
	if next.Config == nil {
		next.Config = make(map[string]string, len(desired.Config))
	}
	for key, value := range desired.Config {
		next.Config[key] = value
	}
	return next
}

// comparableIdentityProvider replaces an already applied secret with the mask
// returned by Keycloak. Any other difference still sends the real value.
func comparableIdentityProvider(current, next IdentityProvider, secretApplied bool) IdentityProvider {
	if !secretApplied || current.Config["clientSecret"] != maskedSecret || next.Config["clientSecret"] == "" {
		return next
	}
	next.Config = maps.Clone(next.Config)
	next.Config["clientSecret"] = maskedSecret
	return next
}

func identityProviderMatches(left, right IdentityProvider) bool {
	return left.Alias == right.Alias &&
		left.DisplayName == right.DisplayName &&
		left.ProviderID == right.ProviderID &&
		left.Enabled == right.Enabled &&
		left.TrustEmail == right.TrustEmail &&
		left.StoreToken == right.StoreToken &&
		left.AddReadTokenRoleOnCreate == right.AddReadTokenRoleOnCreate &&
		left.LinkOnly == right.LinkOnly &&
		left.FirstBrokerLoginFlowAlias == right.FirstBrokerLoginFlowAlias &&
		left.PostBrokerLoginFlowAlias == right.PostBrokerLoginFlowAlias &&
		maps.Equal(left.Config, right.Config)
}
