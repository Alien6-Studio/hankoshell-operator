package controller

import (
	"context"
	"testing"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/adoption"
	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func conflictSnapshot() *workloadSnapshot {
	s := &workloadSnapshot{}
	s.trust.UID = "trust-uid"
	s.trust.Spec.SourceRef = "kc"
	s.trust.Spec.KeycloakAlias = "kubernetes"
	s.trust.Spec.Kubernetes.Issuer = "https://cluster.example.test"
	s.realm.Name = "realm"
	return s
}

func TestClassifyForeignProviders(t *testing.T) {
	s := conflictSnapshot()
	for name, tc := range map[string]struct {
		provider keycloak.KubernetesTrust
		reason   string
	}{
		"owner on other alias":   {keycloak.KubernetesTrust{Alias: "other", Config: keycloak.KubernetesTrustConfig{Owner: "trust-uid"}}, "OwnershipConflict"},
		"unqualified kubernetes": {keycloak.KubernetesTrust{Alias: "other", ProviderID: "kubernetes"}, "UnsupportedNativeState"},
		"own alias wrong type":   {keycloak.KubernetesTrust{Alias: "kubernetes", ProviderID: "oidc"}, "ProviderConflict"},
		"same issuer":            {keycloak.KubernetesTrust{Alias: "other", ProviderID: "oidc", Config: keycloak.KubernetesTrustConfig{Issuer: "https://cluster.example.test"}}, "ProviderConflict"},
	} {
		s.providers = []keycloak.KubernetesTrust{tc.provider}
		if _, err := foreignProviderInventory(s); trustReason(err) != tc.reason {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	s.providers = []keycloak.KubernetesTrust{
		{InternalID: "b", Alias: "corp", ProviderID: "oidc", Config: keycloak.KubernetesTrustConfig{Issuer: "http://insecure.test", Owner: "x"}},
		{InternalID: "own", Alias: "kubernetes", ProviderID: "kubernetes", Qualified: true},
		{InternalID: "a", Alias: "google", ProviderID: "oidc", Config: keycloak.KubernetesTrustConfig{Issuer: "https://accounts.example.test"}},
		{InternalID: "a", Alias: "dup", ProviderID: "oidc"},
	}
	foreign, err := foreignProviderInventory(s)
	if err != nil || len(foreign) != 3 || foreign[2].ID != "b" {
		t.Fatalf("foreign = %+v, %v", foreign, err)
	}
	if foreign[2].Issuer != "" || foreign[2].Owner != "foreign" || foreign[0].Owner != "unmarked" {
		t.Fatalf("classification = %+v", foreign)
	}
}

func TestWorkloadRealmConflictSources(t *testing.T) {
	ctx := context.Background()
	kube := controllerTestClient(controllerTestScheme(t))
	r := &HankoWorkloadTrustReconciler{Client: kube, APIReader: kube}
	s := conflictSnapshot()
	if err := r.workloadRealmConflict(ctx, s, &api.HankoRealm{}); err != nil {
		t.Fatalf("realm without providers = %v", err)
	}
	providers := []api.RealmIdentityProvider{{Alias: "kubernetes"}}
	for name, meta := range map[string]metav1.ObjectMeta{
		"missing source": {Name: "realm", Namespace: "auth", Annotations: map[string]string{adoption.SourceAnnotation: "other"}},
		"missing import": {Name: "realm", Namespace: "auth", Labels: map[string]string{importedByLabel: "gone"}},
	} {
		realm := &api.HankoRealm{ObjectMeta: meta, Spec: api.HankoRealmSpec{IdentityProviders: providers}}
		if err := r.workloadRealmConflict(ctx, s, realm); trustReason(err) != "SourceUnavailable" {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	s.source.client = keycloak.New("http://127.0.0.1:1", "c", "s", keycloak.WithInsecureHTTP())
	realm := &api.HankoRealm{ObjectMeta: metav1.ObjectMeta{Name: "realm", Namespace: "auth"}, Spec: api.HankoRealmSpec{IdentityProviders: providers}}
	if err := r.workloadRealmConflict(ctx, s, realm); trustReason(err) != "SourceUnavailable" {
		t.Fatalf("unreadable realm = %v", err)
	}
}
