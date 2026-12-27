package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	hankoshv1alpha1 "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
)

func smtpRealm(source hankoshv1alpha1.RealmSMTPSecretSource) *hankoshv1alpha1.HankoRealm {
	return &hankoshv1alpha1.HankoRealm{
		ObjectMeta: metav1.ObjectMeta{Name: "acme", Namespace: "test", UID: "uid", Finalizers: []string{realmFinalizerName}},
		Spec: hankoshv1alpha1.HankoRealmSpec{DisplayName: "Acme", SecurityProfile: &hankoshv1alpha1.RealmSecurityProfile{PasswordMinLength: 14}, SMTP: &hankoshv1alpha1.RealmSMTPSpec{
			Host: "mail.example", Port: 587, From: "iam@example.com",
			Authentication: &hankoshv1alpha1.RealmSMTPAuthentication{Username: "mailer", Password: &source},
		}},
	}
}

func TestRealmSMTPCredentialIsFollowed(t *testing.T) {
	provider := map[string]any{
		"id": "provider-id", "realm": "acme", "attributes": map[string]any{keycloak.RealmOwnerAttribute: "uid"},
	}
	var passwords []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		switch {
		case strings.HasSuffix(request.URL.Path, "/protocol/openid-connect/token"):
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "token", "expires_in": 300})
		case request.URL.Path != "/admin/realms/acme":
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case request.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(provider)
		default:
			var payload map[string]any
			_ = json.NewDecoder(request.Body).Decode(&payload)
			maps.Copy(provider, payload)
			if smtp, ok := payload["smtpServer"].(map[string]any); ok {
				password, _ := smtp["password"].(string)
				passwords = append(passwords, password)
				smtp["password"] = "**********"
			}
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer server.Close()

	realm := smtpRealm(hankoshv1alpha1.RealmSMTPSecretSource{SecretRef: &corev1.SecretKeySelector{
		LocalObjectReference: corev1.LocalObjectReference{Name: "smtp"}, Key: "password",
	}})
	scheme := controllerTestScheme(t)
	k8sClient := controllerTestClient(scheme, realm)
	reconciler := &HankoRealmReconciler{
		Client: k8sClient, Scheme: scheme, Pool: keycloak.NewPool(keycloak.New(server.URL, "operator", "secret", keycloak.WithInsecureHTTP())),
	}
	reconcile := func() (*hankoshv1alpha1.HankoRealm, error) {
		t.Helper()
		_, err := reconciler.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(realm)})
		var actual hankoshv1alpha1.HankoRealm
		if getErr := k8sClient.Get(context.Background(), client.ObjectKeyFromObject(realm), &actual); getErr != nil {
			t.Fatal(getErr)
		}
		return &actual, err
	}

	actual, err := reconcile()
	if !errors.Is(err, errSMTPSecretUnavailable) {
		t.Fatalf("missing Secret was not reported: %v", err)
	}
	if condition := meta.FindStatusCondition(actual.Status.Conditions, "EmailDeliveryReady"); condition == nil || condition.Reason != "SMTPSecretUnavailable" {
		t.Fatalf("missing Secret is not visible: %#v", actual.Status.Conditions)
	}
	if !strings.HasPrefix(fmt.Sprint(provider["passwordPolicy"]), "length(14)") || len(passwords) != 0 {
		t.Fatalf("security settings must not wait for the mail credential: %v, passwords sent: %d", provider["passwordPolicy"], len(passwords))
	}

	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "smtp", Namespace: "test", UID: "secret-uid"}, Data: map[string][]byte{"password": []byte("first")}}
	if err := k8sClient.Create(context.Background(), secret); err != nil {
		t.Fatal(err)
	}
	if actual, err = reconcile(); err != nil {
		t.Fatal(err)
	}
	firstRevision := actual.Status.SMTPSecretRevision
	if condition := meta.FindStatusCondition(actual.Status.Conditions, "EmailDeliveryReady"); condition == nil || condition.Status != metav1.ConditionTrue || firstRevision == "" {
		t.Fatalf("mail server is not reported: %#v", actual.Status)
	}
	if _, err = reconcile(); err != nil {
		t.Fatal(err)
	}
	secret.Data["password"] = []byte("second")
	if err := k8sClient.Update(context.Background(), secret); err != nil {
		t.Fatal(err)
	}
	if actual, err = reconcile(); err != nil {
		t.Fatal(err)
	}
	if strings.Join(passwords, ",") != "first,second" || actual.Status.SMTPSecretRevision == firstRevision {
		t.Fatalf("credential was not written exactly once per value: %d writes", len(passwords))
	}
}

func TestResolveRealmSMTPSources(t *testing.T) {
	reconciler := &HankoRealmReconciler{Client: controllerTestClient(controllerTestScheme(t))}
	realm := smtpRealm(hankoshv1alpha1.RealmSMTPSecretSource{VaultKey: "smtp"})
	server, revision, err := reconciler.resolveRealmSMTP(context.Background(), realm)
	if err != nil || server.Password != "${vault.smtp}" || revision != "" || server.SecretApplied || !server.StartTLS {
		t.Fatalf("vault reference: %#v %q %v", server, revision, err)
	}
	realm.Spec.SMTP.Authentication = &hankoshv1alpha1.RealmSMTPAuthentication{Username: "mailer", OAuth2: &hankoshv1alpha1.RealmSMTPOAuth2{
		TokenURL: "https://login.example/token", ClientID: "mail", Scope: "send",
		ClientSecret: hankoshv1alpha1.RealmSMTPSecretSource{VaultKey: "oauth"},
	}}
	if server, _, err = reconciler.resolveRealmSMTP(context.Background(), realm); err != nil || server.OAuth2 == nil || server.OAuth2.ClientSecret != "${vault.oauth}" || server.Password != "" {
		t.Fatalf("OAuth2 reference: %#v %v", server, err)
	}
	realm.Spec.SMTP.Authentication.OAuth2.ClientSecret = hankoshv1alpha1.RealmSMTPSecretSource{}
	if _, _, err = reconciler.resolveRealmSMTP(context.Background(), realm); !errors.Is(err, errSMTPSecretUnavailable) {
		t.Fatalf("empty reference was accepted: %v", err)
	}
	realm.Spec.SMTP.Authentication = nil
	if server, _, err = reconciler.resolveRealmSMTP(context.Background(), realm); err != nil || server.Username != "" {
		t.Fatalf("server without authentication: %#v %v", server, err)
	}
	realm.Spec.SMTP = nil
	if server, _, err = reconciler.resolveRealmSMTP(context.Background(), realm); err != nil || server != nil {
		t.Fatalf("undeclared server: %#v %v", server, err)
	}
}
