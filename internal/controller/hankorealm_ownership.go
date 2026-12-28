package controller

import (
	"context"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hankoshv1alpha1 "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
)

// adoptKeycloakRealmAnnotation names the exact provider realm ID an
// administrator lets a HankoRealm take over.
const adoptKeycloakRealmAnnotation = "hanko.sh/adopt-keycloak-realm-id"

var errRealmNotOwned = errors.New("provider realm is not owned by this HankoRealm")

// checkRealmOwnership accepts a provider realm created by this HankoRealm, one
// it already managed before ownership was recorded, or one explicitly adopted.
func checkRealmOwnership(realm *hankoshv1alpha1.HankoRealm, provider *keycloak.Realm) error {
	owner := provider.Attributes[keycloak.RealmOwnerAttribute]
	if owner != "" && owner == string(realm.UID) {
		return nil
	}
	if provider.ID != "" && realm.Annotations[adoptKeycloakRealmAnnotation] == provider.ID {
		return nil
	}
	if owner == "" && provider.ID != "" && realm.Status.KeycloakRealmID == provider.ID {
		return nil
	}
	return fmt.Errorf("%w: %q (provider ID %s); set annotation %s to that ID to adopt it",
		errRealmNotOwned, realm.Name, provider.ID, adoptKeycloakRealmAnnotation)
}

// releaseUnownedRealm drops the finalizer when the provider realm belongs to
// something else. It reports whether the deletion is finished.
func (r *HankoRealmReconciler) releaseUnownedRealm(ctx context.Context, realm *hankoshv1alpha1.HankoRealm, kc *keycloak.Client) (bool, error) {
	provider, err := kc.GetRealm(ctx, realm.Name)
	if keycloak.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read realm ownership before deletion: %w", err)
	}
	ownership := checkRealmOwnership(realm, provider)
	if ownership == nil {
		return false, nil
	}
	if err := r.removeRealmFinalizer(ctx, realm, "release unowned realm finalizer"); err != nil {
		return false, err
	}
	if r.Recorder != nil {
		r.Recorder.Eventf(realm, nil, corev1.EventTypeWarning, "RealmReleased", "Reconcile", "%s",
			fmt.Sprintf("HankoRealm %q released; the provider realm was not deleted because it is not owned", realm.Name))
	}
	log.FromContext(ctx).Info("released a provider realm that is not owned", "realm", realm.Name, "reason", ownership.Error())
	return true, nil
}
