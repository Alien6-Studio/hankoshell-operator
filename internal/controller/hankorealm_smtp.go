package controller

import (
	"context"
	"errors"
	"fmt"

	hankoshv1alpha1 "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// errSMTPSecretUnavailable reports a credential reference that cannot be read.
var errSMTPSecretUnavailable = errors.New("SMTP credential is unavailable")

// resolveRealmSMTP reads the declared mail server and the revision of its
// Secret. Both are empty when the realm does not manage SMTP.
func (r *HankoRealmReconciler) resolveRealmSMTP(ctx context.Context, realm *hankoshv1alpha1.HankoRealm) (*keycloak.SMTPServer, string, error) {
	spec := realm.Spec.SMTP
	if spec == nil {
		return nil, "", nil
	}
	server := &keycloak.SMTPServer{
		Host: spec.Host, Port: spec.Port,
		StartTLS: spec.TLS == "" || spec.TLS == "StartTLS", ImplicitTLS: spec.TLS == "Implicit",
		From: spec.From, FromName: spec.FromName,
		ReplyTo: spec.ReplyTo, ReplyToName: spec.ReplyToName, EnvelopeFrom: spec.EnvelopeFrom,
	}
	auth := spec.Authentication
	if auth == nil {
		return server, "", nil
	}
	server.Username = auth.Username
	source := auth.Password
	if auth.OAuth2 != nil {
		source = &auth.OAuth2.ClientSecret
	}
	credential, revision, err := r.realmSMTPCredential(ctx, realm.Namespace, source)
	if err != nil {
		return nil, "", err
	}
	if auth.OAuth2 != nil {
		server.OAuth2 = &keycloak.SMTPOAuth2{
			TokenURL: auth.OAuth2.TokenURL, ClientID: auth.OAuth2.ClientID,
			Scope: auth.OAuth2.Scope, ClientSecret: credential,
		}
	} else {
		server.Password = credential
	}
	server.SecretApplied = revision != "" && revision == realm.Status.SMTPSecretRevision
	return server, revision, nil
}

func (r *HankoRealmReconciler) realmSMTPCredential(ctx context.Context, namespace string, source *hankoshv1alpha1.RealmSMTPSecretSource) (string, string, error) {
	switch {
	case source == nil:
		return "", "", fmt.Errorf("%w: no reference is declared", errSMTPSecretUnavailable)
	case source.VaultKey != "":
		return keycloak.VaultExpression(source.VaultKey), "", nil
	case source.SecretRef == nil:
		return "", "", fmt.Errorf("%w: no reference is declared", errSMTPSecretUnavailable)
	}
	ref := source.SecretRef
	var secret corev1.Secret
	if err := r.Get(ctx, types.NamespacedName{Name: ref.Name, Namespace: namespace}, &secret); err != nil {
		return "", "", fmt.Errorf("%w: read Secret %s/%s: %w", errSMTPSecretUnavailable, namespace, ref.Name, err)
	}
	value := secret.Data[ref.Key]
	if len(value) == 0 {
		return "", "", fmt.Errorf("%w: Secret %s/%s key %q is missing or empty", errSMTPSecretUnavailable, namespace, ref.Name, ref.Key)
	}
	return string(value), clientSecretRevision(&secret, ref.Key), nil
}

// recordRealmSMTP reports the declared mail server after Keycloak accepted it.
func recordRealmSMTP(realm *hankoshv1alpha1.HankoRealm, revision string) {
	realm.Status.SMTPSecretRevision = revision
	if realm.Spec.SMTP != nil {
		setCondition(&realm.Status.Conditions, "EmailDeliveryReady", metav1.ConditionTrue, "RealmSMTPReconciled",
			fmt.Sprintf("Keycloak uses the declared mail server %s:%d; delivery itself is not tested", realm.Spec.SMTP.Host, realm.Spec.SMTP.Port))
	}
}
