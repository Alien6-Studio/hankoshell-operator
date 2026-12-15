package keycloak

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Alien6-Studio/hankoshell-operator/internal/adoption"
	"github.com/Alien6-Studio/hankoshell-operator/internal/workloadauth"
)

const (
	workloadAlias   = "qualified-kube"
	workloadSubject = "system:serviceaccount:workload:worker"
	workloadOwner   = "owner-uid"
)

// workloadClientFake keeps one realm of client documents in memory and applies
// Keycloak's partial-update semantics, including null attribute removal.
type workloadClientFake struct {
	mu      sync.Mutex
	clients map[string]map[string]any
	puts    int
	deletes int
}

func newWorkloadClientFake(t *testing.T) (*workloadClientFake, *Client) {
	t.Helper()
	fake := &workloadClientFake{clients: map[string]map[string]any{}}
	server := httptest.NewServer(http.HandlerFunc(fake.serve))
	t.Cleanup(server.Close)
	return fake, New(server.URL, "client", "secret", WithInsecureHTTP())
}

func (f *workloadClientFake) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == orgProbeTokenPath {
		_, _ = w.Write([]byte(`{"access_token":"token","expires_in":60}`))
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	const base = "/admin/realms/acme/clients"
	rest := strings.TrimPrefix(r.URL.Path, base)
	id, child, _ := strings.Cut(strings.TrimPrefix(rest, "/"), "/")
	switch {
	case r.Method == http.MethodGet && rest == "":
		matches := []map[string]any{}
		for _, doc := range f.clients {
			if doc["clientId"] == r.URL.Query().Get("clientId") {
				matches = append(matches, map[string]any{"id": doc["id"], "clientId": doc["clientId"]})
			}
		}
		_ = json.NewEncoder(w).Encode(matches)
	case r.Method == http.MethodPost && rest == "":
		var doc map[string]any
		_ = json.NewDecoder(r.Body).Decode(&doc)
		doc["publicClient"], doc["standardFlowEnabled"], doc["directAccessGrantsEnabled"] = false, false, false
		doc["implicitFlowEnabled"], doc["fullScopeAllowed"] = false, false
		f.clients[doc["id"].(string)] = doc
		w.WriteHeader(http.StatusCreated)
	case f.clients[id] == nil:
		http.NotFound(w, r)
	case r.Method == http.MethodGet && child == "":
		_ = json.NewEncoder(w).Encode(f.clients[id])
	case r.Method == http.MethodGet && child == "protocol-mappers/models":
		_, _ = w.Write([]byte(`[]`))
	case r.Method == http.MethodGet && child == "client-secret":
		_, _ = w.Write([]byte(`{"value":"transition-secret"}`))
	case r.Method == http.MethodPut && child == "":
		f.puts++
		var patch map[string]any
		_ = json.NewDecoder(r.Body).Decode(&patch)
		f.merge(f.clients[id], patch)
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodDelete && child == "":
		f.deletes++
		delete(f.clients, id)
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

func (f *workloadClientFake) merge(doc, patch map[string]any) {
	for key, value := range patch {
		if key != "attributes" {
			doc[key] = value
			continue
		}
		attrs, _ := doc["attributes"].(map[string]any)
		if attrs == nil {
			attrs = map[string]any{}
		}
		for name, v := range value.(map[string]any) {
			if v == nil {
				delete(attrs, name)
			} else {
				attrs[name] = v
			}
		}
		doc["attributes"] = attrs
	}
}

func (f *workloadClientFake) seed(id, clientID, method string, attrs map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clients[id] = map[string]any{
		"id": id, "clientId": clientID, "protocol": "openid-connect", "enabled": true,
		"publicClient": false, "standardFlowEnabled": false, "serviceAccountsEnabled": true,
		"directAccessGrantsEnabled": false, "implicitFlowEnabled": false, "fullScopeAllowed": false,
		"redirectUris": []any{}, "webOrigins": []any{}, "clientAuthenticatorType": method, "attributes": attrs,
	}
}

func ownedServiceAccountAttributes(extra map[string]any) map[string]any {
	attrs := map[string]any{adoption.ClientOwnerKindKey: "HankoServiceAccount", adoption.ClientOwnerUIDKey: workloadOwner}
	maps.Copy(attrs, extra)
	return attrs
}

func workload() FederatedWorkload {
	return FederatedWorkload{Realm: "acme", ClientID: "worker", UID: workloadOwner, Alias: workloadAlias, Subject: workloadSubject}
}

func allowed(context.Context) error { return nil }

func refused(context.Context) error { return errors.New("authority withdrawn") }

func TestCreateFederatedServiceAccount(t *testing.T) {
	fake, client := newWorkloadClientFake(t)
	ctx := context.Background()
	if err := client.CreateFederatedServiceAccount(ctx, workload(), "uuid-1", map[string]string{"locale": "fr"}, allowed); err != nil {
		t.Fatalf("CreateFederatedServiceAccount: %v", err)
	}
	attrs := fake.clients["uuid-1"]["attributes"].(map[string]any)
	if attrs[jwtIssuerAttribute] != workloadAlias || attrs[jwtSubjectAttribute] != workloadSubject || attrs["locale"] != "fr" {
		t.Fatalf("created attributes = %#v", attrs)
	}
	// The client now exists, so a second create must refuse.
	if err := client.CreateFederatedServiceAccount(ctx, workload(), "uuid-2", nil, allowed); !errors.Is(err, ErrApplicationPrecondition) {
		t.Fatalf("duplicate create error = %v", err)
	}
	for name, attrs := range map[string]map[string]string{
		"reserved":   {adoption.ReceiptKey: "x"},
		"credential": {"jwt.credential.kid": "x"},
		"workload":   {"hanko.sh/workload-trust": "x"},
		"secret":     {"client.secret.expiry": "x"},
		"saml":       {"saml.artifact.binding.identifier": "x"},
	} {
		if validFederatedCreate("uuid", workloadOwner, workloadAlias, workloadSubject, attrs) {
			t.Fatalf("%s attribute must be refused", name)
		}
	}
	if validFederatedCreate("uuid", workloadOwner, "Not_A_DNS", workloadSubject, nil) || validFederatedCreate("", workloadOwner, workloadAlias, workloadSubject, nil) {
		t.Fatal("unqualified issuer or empty UUID must be refused")
	}
	if err := client.CreateFederatedServiceAccount(ctx, FederatedWorkload{Realm: "acme", ClientID: "other", UID: workloadOwner, Alias: workloadAlias, Subject: workloadSubject}, "uuid-3", nil, refused); !errors.Is(err, ErrApplicationPrecondition) {
		t.Fatalf("withdrawn authority error = %v", err)
	}
}

func TestServiceAccountAuthenticatorTransitions(t *testing.T) {
	fake, client := newWorkloadClientFake(t)
	ctx := context.Background()
	fake.seed("uuid-1", "worker", clientSecretMethod, ownedServiceAccountAttributes(map[string]any{"locale": "fr"}))

	for _, method := range []string{federatedJWTMethod, clientSecretMethod} {
		snapshot, err := client.ReadClientOwnership(ctx, "acme", "worker")
		if err != nil {
			t.Fatalf("read %s: %v", method, err)
		}
		before, err := snapshot.AuthenticationStateHash()
		if err != nil {
			t.Fatalf("before hash %s: %v", method, err)
		}
		after, err := snapshot.AuthenticationTargetHash(method, workloadAlias, workloadSubject, true)
		if err != nil {
			t.Fatalf("target hash %s: %v", method, err)
		}
		change := AuthenticatorChange{Method: method, Expected: snapshot, BeforeHash: before, AfterHash: after, Enable: true}
		if err := client.ApplyServiceAccountAuthenticator(ctx, workload(), change, allowed); err != nil {
			t.Fatalf("apply %s: %v", method, err)
		}
		if got := fake.clients["uuid-1"]["clientAuthenticatorType"]; got != method {
			t.Fatalf("method after %s = %v", method, got)
		}
		// Replaying the applied transition is idempotent and writes nothing.
		puts := fake.puts
		if err := client.ApplyServiceAccountAuthenticator(ctx, workload(), change, allowed); err != nil || fake.puts != puts {
			t.Fatalf("replay %s = %v, puts %d -> %d", method, err, puts, fake.puts)
		}
	}
	attrs := fake.clients["uuid-1"]["attributes"].(map[string]any)
	if _, present := attrs[jwtIssuerAttribute]; present || attrs["locale"] != "fr" {
		t.Fatalf("attributes after return to secret = %#v", attrs)
	}

	snapshot, _ := client.ReadClientOwnership(ctx, "acme", "worker")
	stale := AuthenticatorChange{Method: federatedJWTMethod, Expected: snapshot, BeforeHash: "stale", AfterHash: "stale"}
	if err := client.ApplyServiceAccountAuthenticator(ctx, workload(), stale, allowed); !errors.Is(err, ErrApplicationPrecondition) {
		t.Fatalf("drifted state error = %v", err)
	}
	unknown := AuthenticatorChange{Method: "password", Expected: snapshot}
	if err := client.ApplyServiceAccountAuthenticator(ctx, workload(), unknown, allowed); !errors.Is(err, ErrApplicationPrecondition) {
		t.Fatalf("unknown method error = %v", err)
	}
	foreign := workload()
	foreign.UID = "someone-else"
	if err := client.ApplyServiceAccountAuthenticator(ctx, foreign, AuthenticatorChange{Method: clientSecretMethod, Expected: snapshot}, allowed); !errors.Is(err, ErrApplicationPrecondition) {
		t.Fatalf("foreign owner error = %v", err)
	}
}

func TestAuthenticationHashesRefuseUnqualifiedSnapshots(t *testing.T) {
	var snapshot *ClientOwnershipSnapshot
	if _, err := snapshot.AuthenticationStateHash(); !errors.Is(err, ErrApplicationPrecondition) {
		t.Fatalf("nil state hash error = %v", err)
	}
	if _, err := snapshot.AuthenticationTargetHash(clientSecretMethod, "", "", false); !errors.Is(err, ErrApplicationPrecondition) {
		t.Fatalf("nil target hash error = %v", err)
	}
	legacy := &Application{ClientAuthenticatorType: clientSecretMethod, WebOrigins: []string{"+"}}
	if !legacyM2MOrigin(legacy) || legacyM2MOrigin(&Application{ClientAuthenticatorType: federatedJWTMethod, WebOrigins: []string{"+"}}) {
		t.Fatal("legacy origin is only the secret client's single + entry")
	}
}

func TestLegacyOriginIsClearedWhenFederating(t *testing.T) {
	fake, client := newWorkloadClientFake(t)
	ctx := context.Background()
	fake.seed("uuid-1", "worker", clientSecretMethod, ownedServiceAccountAttributes(nil))
	fake.clients["uuid-1"]["webOrigins"] = []any{"+"}
	snapshot, err := client.ReadClientOwnership(ctx, "acme", "worker")
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	before, _ := snapshot.AuthenticationStateHash()
	after, err := snapshot.AuthenticationTargetHash(federatedJWTMethod, workloadAlias, workloadSubject, false)
	if err != nil {
		t.Fatalf("target hash: %v", err)
	}
	change := AuthenticatorChange{Method: federatedJWTMethod, Expected: snapshot, BeforeHash: before, AfterHash: after}
	if err := client.ApplyServiceAccountAuthenticator(ctx, workload(), change, allowed); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if origins := fake.clients["uuid-1"]["webOrigins"].([]any); len(origins) != 0 {
		t.Fatalf("legacy origin retained: %#v", origins)
	}
}

func TestRecoverServiceAccountTransitionSecret(t *testing.T) {
	fake, client := newWorkloadClientFake(t)
	ctx := context.Background()
	fake.seed("uuid-1", "worker", clientSecretMethod, ownedServiceAccountAttributes(nil))
	snapshot, _ := client.ReadClientOwnership(ctx, "acme", "worker")
	hash, err := snapshot.AuthenticationStateHash()
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	journal := workloadauth.Journal{DesiredMode: "Secret", ClientUUID: "uuid-1", NativeStateHash: hash}
	secret, err := client.RecoverServiceAccountTransitionSecret(ctx, "acme", "worker", workloadOwner, journal, allowed)
	if err != nil || secret != "transition-secret" {
		t.Fatalf("recover = %q, %v", secret, err)
	}
	for name, j := range map[string]workloadauth.Journal{
		"federated mode": {DesiredMode: "Federated", ClientUUID: "uuid-1", NativeStateHash: hash},
		"other client":   {DesiredMode: "Secret", ClientUUID: "uuid-2", NativeStateHash: hash},
		"drifted state":  {DesiredMode: "Secret", ClientUUID: "uuid-1", NativeStateHash: "other"},
	} {
		if _, err := client.RecoverServiceAccountTransitionSecret(ctx, "acme", "worker", workloadOwner, j, allowed); !errors.Is(err, ErrApplicationPrecondition) {
			t.Fatalf("%s error = %v", name, err)
		}
	}
	if _, err := client.RecoverServiceAccountTransitionSecret(ctx, "acme", "worker", workloadOwner, journal, refused); !errors.Is(err, ErrApplicationPrecondition) {
		t.Fatalf("withdrawn authority error = %v", err)
	}
}

func TestFederatedServiceAccountOwnershipLifecycle(t *testing.T) {
	fake, client := newWorkloadClientFake(t)
	ctx := context.Background()
	fake.seed("uuid-1", "worker", federatedJWTMethod, ownedServiceAccountAttributes(map[string]any{jwtIssuerAttribute: workloadAlias, jwtSubjectAttribute: workloadSubject}))

	if err := client.CheckFederatedServiceAccountOwned(ctx, "acme", "worker", workloadOwner, workloadAlias, workloadSubject); err != nil {
		t.Fatalf("owned check: %v", err)
	}
	if err := client.CheckFederatedServiceAccountOwned(ctx, "acme", "worker", "someone-else", workloadAlias, workloadSubject); !errors.Is(err, ErrApplicationPrecondition) {
		t.Fatalf("foreign check error = %v", err)
	}

	if err := client.SyncFederatedServiceAccountAttributesIfOwned(ctx, workload(), nil, allowed); err != nil {
		t.Fatalf("empty sync: %v", err)
	}
	if err := client.SyncFederatedServiceAccountAttributesIfOwned(ctx, workload(), map[string]string{"locale": "fr"}, allowed); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if got := fake.clients["uuid-1"]["attributes"].(map[string]any)["locale"]; got != "fr" {
		t.Fatalf("synced locale = %v", got)
	}
	puts := fake.puts
	if err := client.SyncFederatedServiceAccountAttributesIfOwned(ctx, workload(), map[string]string{"locale": "fr"}, allowed); err != nil || fake.puts != puts {
		t.Fatalf("unchanged sync = %v, puts %d -> %d", err, puts, fake.puts)
	}
	if err := client.SyncFederatedServiceAccountAttributesIfOwned(ctx, workload(), map[string]string{adoption.ReceiptKey: "x"}, allowed); !errors.Is(err, ErrApplicationPrecondition) {
		t.Fatalf("reserved sync error = %v", err)
	}

	expected, err := client.GetApplication(ctx, "acme", "worker")
	if err != nil {
		t.Fatalf("read expected: %v", err)
	}
	drifted := *expected
	drifted.Enabled = false
	if err := client.DeleteFederatedServiceAccountIfOwned(ctx, workload(), &drifted, allowed); !errors.Is(err, ErrApplicationPrecondition) {
		t.Fatalf("drifted delete error = %v", err)
	}
	if err := client.DeleteFederatedServiceAccountIfOwned(ctx, workload(), expected, refused); !errors.Is(err, ErrApplicationPrecondition) {
		t.Fatalf("withdrawn delete error = %v", err)
	}
	if err := client.DeleteFederatedServiceAccountIfOwned(ctx, workload(), expected, allowed); err != nil || fake.deletes != 1 {
		t.Fatalf("delete = %v, deletes %d", err, fake.deletes)
	}
	if err := client.DeleteFederatedServiceAccountIfOwned(ctx, workload(), expected, allowed); err != nil {
		t.Fatalf("delete absent: %v", err)
	}
	if err := client.CheckFederatedServiceAccountOwned(ctx, "acme", "worker", workloadOwner, workloadAlias, workloadSubject); !errors.Is(err, ErrApplicationPrecondition) {
		t.Fatalf("absent check error = %v", err)
	}
}
