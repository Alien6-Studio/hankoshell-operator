//go:build integration

package v1alpha1_test

import (
	"context"
	"fmt"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func checkLocalizationAndRetirementAdmission(t *testing.T, ctx context.Context, kube client.Client) {
	t.Helper()
	languages := func(fields map[string]any) map[string]any { return map[string]any{"localization": fields} }
	retire := func(grants ...any) map[string]any {
		return map[string]any{"sourceRef": "keycloak", "retire": []any{map[string]any{"realm": "example", "groupRoles": grants}}}
	}
	grant := map[string]any{"group": "/team", "realmRole": "legacy"}
	for n, test := range []struct {
		kind  string
		spec  map[string]any
		valid bool
	}{
		{"HankoRealm", languages(map[string]any{"enabled": true, "supportedLocales": []any{"en", "pt-BR"}, "defaultLocale": "en"}), true},
		{"HankoRealm", languages(map[string]any{"enabled": false}), true},
		{"HankoRealm", languages(map[string]any{"enabled": true}), false},
		{"HankoRealm", languages(map[string]any{"enabled": true, "supportedLocales": []any{"en"}}), false},
		{"HankoRealm", languages(map[string]any{"enabled": true, "supportedLocales": []any{"en"}, "defaultLocale": "fr"}), false},
		{"HankoRealm", languages(map[string]any{"enabled": false, "defaultLocale": "fr"}), false},
		{"HankoRealm", languages(map[string]any{"enabled": true, "supportedLocales": []any{"not a locale"}, "defaultLocale": "not a locale"}), false},
		{"HankoImport", retire(grant), true},
		{"HankoImport", retire(), false},
		{"HankoImport", retire(grant, grant), false},
		{"HankoImport", retire(map[string]any{"group": "team", "realmRole": "legacy"}), false},
	} {
		object := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "hanko.sh/v1alpha1", "kind": test.kind, "spec": test.spec,
			"metadata": map[string]any{"name": fmt.Sprintf("admission-%d", n), "namespace": "auth"},
		}}
		if err := kube.Create(ctx, object); test.valid && err != nil || !test.valid && !apierrors.IsInvalid(err) {
			t.Fatalf("case %d (valid: %v): %v", n, test.valid, err)
		}
	}
}
