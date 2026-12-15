package keycloak

import (
	"context"
	"errors"
	"testing"
)

func TestCheckAuthorizationReconcileTarget(t *testing.T) {
	model := AuthorizationModel{ApplicationRef: "app"}
	ctx := context.Background()
	if err := checkAuthorizationReconcileTarget(ctx, model, AuthorizationManagedObjects{}, authorizationReconcileTarget{clientID: "c1"}); err == nil {
		t.Fatal("expected a service account requirement error")
	}
	target := authorizationReconcileTarget{clientID: "c1", serviceAccountEnabled: true}
	err := checkAuthorizationReconcileTarget(ctx, model, AuthorizationManagedObjects{ResourceServerID: "other"}, target)
	if !errors.Is(err, ErrAuthorizationOwnershipConflict) {
		t.Fatalf("changed backing application error = %v", err)
	}
	if err := checkAuthorizationReconcileTarget(ctx, model, AuthorizationManagedObjects{ResourceServerID: "c1"}, target); err != nil {
		t.Fatalf("owned target rejected: %v", err)
	}
}

func TestEnableAuthorizationForReconcileRejectsForeignEnabledService(t *testing.T) {
	c := &Client{}
	model := AuthorizationModel{ApplicationRef: "app"}
	err := c.enableAuthorizationForReconcile(context.Background(), model, AuthorizationManagedObjects{}, authorizationReconcileTarget{clientID: "c1", enabled: true})
	if !errors.Is(err, ErrAuthorizationOwnershipConflict) {
		t.Fatalf("foreign enabled service error = %v", err)
	}
	owned := AuthorizationManagedObjects{ResourceServerID: "c1"}
	if err := c.enableAuthorizationForReconcile(context.Background(), model, owned, authorizationReconcileTarget{clientID: "c1", enabled: true}); err != nil {
		t.Fatalf("owned enabled service rejected: %v", err)
	}
}

func TestSettledAuthorizationReconcileSkipsWithoutOwnerOrWhenDisabled(t *testing.T) {
	c := &Client{}
	ctx := context.Background()
	for name, tc := range map[string]struct {
		model  AuthorizationModel
		target authorizationReconcileTarget
	}{
		"no owner":   {AuthorizationModel{}, authorizationReconcileTarget{enabled: true}},
		"disabled":   {AuthorizationModel{OwnerUID: "u"}, authorizationReconcileTarget{}},
		"delegation": {AuthorizationModel{OwnerUID: "u"}, authorizationReconcileTarget{enabled: true, representation: map[string]any{"attributes": map[string]any{BoundedDelegationAttribute: "x"}}}},
	} {
		_, ok, err := c.settledAuthorizationReconcile(ctx, tc.model, AuthorizationManagedObjects{}, tc.target)
		if ok || err != nil {
			t.Fatalf("%s: ok=%v err=%v", name, ok, err)
		}
	}
}

func TestAuthorizationGraphSettledRequiresEveryOwnedEntryObserved(t *testing.T) {
	ref := []AuthorizationManagedReference{{}}
	owned := AuthorizationManagedObjects{Scopes: ref}
	settled := AuthorizationState{Observation: AuthorizationObservation{Complete: true}}
	if authorizationGraphSettled(owned, settled) {
		t.Fatal("unobserved owned scope must not settle")
	}
	settled.Observation.Scopes = []ObservedAuthorizationScope{{}}
	if !authorizationGraphSettled(owned, settled) {
		t.Fatal("fully observed graph should settle")
	}
	settled.Drifted = true
	if authorizationGraphSettled(owned, settled) {
		t.Fatal("drifted graph must not settle")
	}
}
