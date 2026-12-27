package keycloak

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
)

// maskedSecret is what Keycloak returns in place of a stored credential.
const maskedSecret = "**********"

// writeOnDrift reads a representation and sends the managed fields only when
// one of them differs. Every Keycloak write records an admin event, so a
// converged object must not be written again. A failed read never leads to a
// write.
func (c *Client) writeOnDrift(ctx context.Context, path string, managed map[string]any) error {
	return c.writeRealmOnDrift(ctx, path, managed, false)
}

// writeRealmOnDrift also accepts the masked SMTP credential of a realm when
// that credential was already sent.
func (c *Client) writeRealmOnDrift(ctx context.Context, path string, managed map[string]any, smtpSecretApplied bool) error {
	desired, err := normalizeRepresentation(managed)
	if err != nil {
		return err
	}
	var current map[string]any
	if err := c.get(ctx, path, &current); err != nil {
		return err
	}
	comparable := desired
	desiredSMTP, managesSMTP := desired[smtpServerField].(map[string]any)
	currentSMTP, _ := current[smtpServerField].(map[string]any)
	if managesSMTP {
		comparable = maps.Clone(desired)
		comparable[smtpServerField] = comparableSMTP(currentSMTP, desiredSMTP, smtpSecretApplied)
	}
	if !representationDrifted(current, comparable) {
		return nil
	}
	if managesSMTP {
		desired[smtpServerField] = mergeSMTP(currentSMTP, desiredSMTP)
	}
	if attributes, ok := desired["attributes"].(map[string]any); ok {
		// Keycloak replaces the whole attribute map of a realm.
		merged := map[string]any{}
		if existing, ok := current["attributes"].(map[string]any); ok {
			maps.Copy(merged, existing)
		}
		maps.Copy(merged, attributes)
		desired["attributes"] = merged
	}
	return c.putJSON(ctx, path, desired)
}

// normalizeRepresentation gives desired values the types of a decoded response.
func normalizeRepresentation(managed map[string]any) (map[string]any, error) {
	body, err := json.Marshal(managed)
	if err != nil {
		return nil, fmt.Errorf("encode managed representation: %w", err)
	}
	var normalized map[string]any
	if err := json.Unmarshal(body, &normalized); err != nil {
		return nil, fmt.Errorf("decode managed representation: %w", err)
	}
	return normalized, nil
}

func representationDrifted(current, desired map[string]any) bool {
	for key, want := range desired {
		if !managedValueMatches(key, current[key], want) {
			return true
		}
	}
	return false
}

func managedValueMatches(key string, current, want any) bool {
	switch typed := want.(type) {
	case string:
		text, ok := current.(string)
		if current != nil && !ok {
			return false
		}
		if key == "passwordPolicy" {
			return slices.Equal(passwordPolicyRules(text), passwordPolicyRules(typed))
		}
		return text == typed
	case []any:
		list, ok := current.([]any)
		if current != nil && !ok {
			return false
		}
		return slices.Equal(sortedValues(list), sortedValues(typed))
	case map[string]any:
		values, ok := current.(map[string]any)
		if current != nil && !ok {
			return false
		}
		return !representationDrifted(values, typed)
	default:
		return reflect.DeepEqual(current, want)
	}
}

// passwordPolicyRules ignores the order in which Keycloak returns the rules.
func passwordPolicyRules(policy string) []string {
	var rules []string
	for _, rule := range strings.Split(policy, " and ") {
		if rule = strings.TrimSpace(rule); rule != "" {
			rules = append(rules, rule)
		}
	}
	slices.Sort(rules)
	return rules
}

func sortedValues(values []any) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		result = append(result, fmt.Sprint(value))
	}
	slices.Sort(result)
	return slices.Compact(result)
}

// clientAttributesConverged reports whether writing next would change nothing.
// Defaults and generated metadata that Keycloak adds by itself are not drift.
func clientAttributesConverged(current, next map[string]any) bool {
	for key, want := range next {
		if !managedValueMatches(key, current[key], want) {
			return false
		}
	}
	for key, value := range current {
		if _, managed := next[key]; managed {
			continue
		}
		if text, ok := value.(string); !ok || !QualifiedClientAttribute(key, text) {
			return false
		}
	}
	return true
}
