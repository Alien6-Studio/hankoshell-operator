//go:build integration

package v1alpha1_test

import (
	"context"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// checkCombinedFieldRules covers rules that span several fields of a request.
func checkCombinedFieldRules(t *testing.T, ctx context.Context, admin client.Client) {
	type fields = map[string]any
	reference := fields{"secretRef": fields{"name": "smtp", "key": "password"}}
	oauth2 := fields{"tokenURL": "https://login.example.test/token", "clientID": "mailer", "scope": "smtp", "clientSecret": reference}
	mail := func(tls string, authentication fields) fields {
		smtp := fields{"host": "smtp.example.test", "port": int64(587), "tls": tls, "from": "noreply@example.test"}
		if authentication != nil {
			smtp["authentication"] = authentication
		}
		return fields{"smtp": smtp}
	}
	retire := func(entry fields) fields {
		return fields{"sourceRef": "source", "retire": []any{entry}}
	}
	combined := retire(fields{"realm": "shared", "realmRoles": []any{"legacy"}})
	combined["realms"] = []any{"shared"}
	for name, test := range map[string]struct {
		kind  string
		spec  fields
		valid bool
	}{
		"password over StartTLS":   {"HankoRealm", mail("StartTLS", fields{"username": "mailer", "password": reference}), true},
		"token over implicit TLS":  {"HankoRealm", mail("Implicit", fields{"username": "mailer", "oauth2": oauth2}), true},
		"clear relay, no password": {"HankoRealm", mail("None", nil), true},
		"password in clear":        {"HankoRealm", mail("None", fields{"username": "mailer", "password": reference}), false},
		"no credential":            {"HankoRealm", mail("StartTLS", fields{"username": "mailer"}), false},
		"two credentials":          {"HankoRealm", mail("StartTLS", fields{"username": "mailer", "password": reference, "oauth2": oauth2}), false},
		"two secret sources": {"HankoRealm", mail("StartTLS", fields{"username": "mailer", "password": fields{
			"secretRef": reference["secretRef"], "vaultKey": "smtp",
		}}), false},
		"retire a role":            {"HankoImport", retire(fields{"realm": "shared", "realmRoles": []any{"legacy"}}), true},
		"retire nothing":           {"HankoImport", retire(fields{"realm": "shared"}), false},
		"retire while importing":   {"HankoImport", combined, false},
		"retire an unrooted group": {"HankoImport", retire(fields{"realm": "shared", "groups": []any{"legacy"}}), false},
	} {
		t.Run(name, func(t *testing.T) {
			object := &unstructured.Unstructured{Object: fields{"spec": test.spec}}
			object.SetAPIVersion("hanko.sh/v1alpha1")
			object.SetKind(test.kind)
			object.SetNamespace("condition-fixtures")
			object.SetName("combined-field-rules")
			err := admin.Create(ctx, object, client.DryRunAll)
			if test.valid && err != nil || !test.valid && !apierrors.IsInvalid(err) {
				t.Fatalf("valid %t, got %v", test.valid, err)
			}
		})
	}
}
