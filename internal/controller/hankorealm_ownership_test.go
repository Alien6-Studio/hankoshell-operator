package controller

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	hankoshv1alpha1 "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
)

func TestRealmOwnershipNeedsProof(t *testing.T) {
	for _, test := range []struct {
		name, owner, statusID, adopted string
		owned                          bool
	}{
		{name: "created by this resource", owner: "uid", owned: true},
		{name: "managed before ownership was recorded", statusID: "provider-id", owned: true},
		{name: "explicitly adopted", adopted: "provider-id", owned: true},
		{name: "explicitly taken over", owner: "other", adopted: "provider-id", owned: true},
		{name: "unknown realm"},
		{name: "recreated under the same name", statusID: "previous-id"},
		{name: "adoption of another realm", adopted: "previous-id"},
		{name: "owned by another resource", owner: "other", statusID: "provider-id"},
	} {
		t.Run(test.name, func(t *testing.T) {
			realm := &hankoshv1alpha1.HankoRealm{ObjectMeta: metav1.ObjectMeta{Name: "acme", UID: "uid"}}
			realm.Status.KeycloakRealmID = test.statusID
			if test.adopted != "" {
				realm.Annotations = map[string]string{adoptKeycloakRealmAnnotation: test.adopted}
			}
			provider := &keycloak.Realm{ID: "provider-id", RealmName: "acme"}
			if test.owner != "" {
				provider.Attributes = map[string]string{keycloak.RealmOwnerAttribute: test.owner}
			}
			err := checkRealmOwnership(realm, provider)
			if (err == nil) != test.owned || err != nil && !errors.Is(err, errRealmNotOwned) {
				t.Fatalf("owned=%t want %t: %v", err == nil, test.owned, err)
			}
		})
	}
	if checkRealmOwnership(&hankoshv1alpha1.HankoRealm{}, &keycloak.Realm{}) == nil {
		t.Fatal("empty identifiers must never match")
	}
}

func TestUnownedRealmIsNeitherChangedNorDeleted(t *testing.T) {
	writes := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		switch {
		case strings.HasSuffix(request.URL.Path, "/protocol/openid-connect/token"):
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "token", "expires_in": 300})
		case request.Method == http.MethodGet && request.URL.Path == "/admin/realms/acme":
			_ = json.NewEncoder(w).Encode(keycloak.Realm{ID: "provider-id", RealmName: "acme"})
		default:
			writes++
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer server.Close()
	realm := &hankoshv1alpha1.HankoRealm{
		ObjectMeta: metav1.ObjectMeta{Name: "acme", Namespace: "test", UID: types.UID("uid"), Finalizers: []string{realmFinalizerName}},
		Spec:       hankoshv1alpha1.HankoRealmSpec{DisplayName: "Acme"},
	}
	scheme := controllerTestScheme(t)
	k8sClient := controllerTestClient(scheme, realm)
	reconciler := &HankoRealmReconciler{
		Client: k8sClient, Scheme: scheme, Pool: keycloak.NewPool(keycloak.New(server.URL, "operator", "secret", keycloak.WithInsecureHTTP())),
	}
	request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(realm)}
	if _, err := reconciler.Reconcile(context.Background(), request); !errors.Is(err, errRealmNotOwned) {
		t.Fatalf("existing realm was not refused: %v", err)
	}
	var actual hankoshv1alpha1.HankoRealm
	if err := k8sClient.Get(context.Background(), request.NamespacedName, &actual); err != nil {
		t.Fatal(err)
	}
	synced := meta.FindStatusCondition(actual.Status.Conditions, "Synced")
	if synced == nil || synced.Reason != "RealmNotOwned" || !strings.Contains(synced.Message, "provider-id") || actual.Status.KeycloakRealmID != "" {
		t.Fatalf("refusal is not actionable: %#v", actual.Status)
	}
	if err := k8sClient.Delete(context.Background(), &actual); err != nil {
		t.Fatal(err)
	}
	if _, err := reconciler.Reconcile(context.Background(), request); err != nil {
		t.Fatalf("release unowned realm: %v", err)
	}
	if err := k8sClient.Get(context.Background(), request.NamespacedName, &actual); !apierrors.IsNotFound(err) {
		t.Fatalf("finalizer was not released: %v", err)
	}
	if writes != 0 {
		t.Fatalf("unowned provider realm received %d writes", writes)
	}
}
