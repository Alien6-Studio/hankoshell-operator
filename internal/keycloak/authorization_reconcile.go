package keycloak

import (
	"context"
	"fmt"
)

// authorizationReconcileTarget is the backing application state read at the
// start of one reconciliation.
type authorizationReconcileTarget struct {
	clientID              string
	enabled               bool
	serviceAccountEnabled bool
	representation        map[string]any
}

// checkAuthorizationReconcileTarget rejects a backing application that cannot
// host the graph, whose identity differs from the owned resource server, or
// whose bounded-delegation document is not owned by this owner.
func checkAuthorizationReconcileTarget(ctx context.Context, model AuthorizationModel, owned AuthorizationManagedObjects, target authorizationReconcileTarget) error {
	if !target.enabled && !target.serviceAccountEnabled {
		return fmt.Errorf("backing application %q must enable a service account; use HankoApplication type m2m", model.ApplicationRef)
	}
	if owned.ResourceServerID != "" && owned.ResourceServerID != target.clientID {
		return fmt.Errorf("%w: backing application changed", ErrAuthorizationOwnershipConflict)
	}
	if !boundedDelegationInProgress(ctx, model.OwnerUID) {
		if _, err := ownedBoundedDocument(target.representation, model.OwnerUID); err != nil {
			return err
		}
	}
	return nil
}

// establishAuthorizationReconcileOwnership returns the ownership set to
// reconcile against. A provider journal supersedes the supplied set. Without
// one, an already-enabled authorization service is a conflict; otherwise the
// resource server is claimed and journaled before any mutation.
func (c *Client) establishAuthorizationReconcileOwnership(ctx context.Context, model AuthorizationModel, owned AuthorizationManagedObjects, target authorizationReconcileTarget) (AuthorizationManagedObjects, error) {
	if model.OwnerUID != "" {
		journal, found, err := c.readAuthorizationOwnership(ctx, model, target.clientID)
		if err != nil {
			return owned, err
		}
		if found {
			owned = journal
		} else if owned, err = c.claimAuthorizationResourceServer(ctx, model, owned, target); err != nil {
			return owned, err
		}
	}
	if err := authorizationOwnershipBudget(model, owned); err != nil {
		return owned, err
	}
	return owned, nil
}

// claimAuthorizationResourceServer journals a disabled resource server as
// owned before any mutation. An enabled one without a journal is foreign.
func (c *Client) claimAuthorizationResourceServer(ctx context.Context, model AuthorizationModel, owned AuthorizationManagedObjects, target authorizationReconcileTarget) (AuthorizationManagedObjects, error) {
	if target.enabled {
		return owned, ErrAuthorizationOwnershipConflict
	}
	owned.ResourceServerID = target.clientID
	if err := authorizationOwnershipBudget(model, owned); err != nil {
		return owned, err
	}
	if err := c.saveAuthorizationOwnership(ctx, model, owned); err != nil {
		return owned, err
	}
	return owned, nil
}

// settledAuthorizationReconcile reports whether the live graph already equals
// the desired projection. Only a current native journal can authorize this
// read-only shortcut. Delegation cleanup and phase checkpoints still use their
// full path.
func (c *Client) settledAuthorizationReconcile(ctx context.Context, model AuthorizationModel, owned AuthorizationManagedObjects, target authorizationReconcileTarget) (AuthorizationState, bool, error) {
	attributes, _ := target.representation["attributes"].(map[string]any)
	_, hasDelegation := attributes[BoundedDelegationAttribute]
	eligible := target.enabled && model.OwnerUID != "" && !hasDelegation && !boundedDelegationInProgress(ctx, model.OwnerUID)
	if !eligible {
		return AuthorizationState{}, false, nil
	}
	settled := AuthorizationState{ResourceServerID: target.clientID, ManagedObjects: owned,
		Observation: AuthorizationObservation{Enabled: true, Complete: true}}
	if err := c.observeAuthorizationGraph(ctx, model, &settled, owned, authorizationBase(model.Realm, target.clientID)); err != nil {
		return AuthorizationState{}, false, err
	}
	if authorizationGraphSettled(owned, settled) {
		return settled, true, nil
	}
	return AuthorizationState{}, false, nil
}

// authorizationGraphSettled is true only when nothing drifted and every owned
// entry was observed: an equal desired projection does not prove that obsolete
// owned references have retired.
func authorizationGraphSettled(owned AuthorizationManagedObjects, settled AuthorizationState) bool {
	return !settled.Drifted && settled.Observation.Complete &&
		len(owned.Scopes) == len(settled.Observation.Scopes) &&
		len(owned.Resources) == len(settled.Observation.Resources) &&
		len(owned.Policies) == len(settled.Observation.Policies) &&
		len(owned.Permissions) == len(settled.Observation.Permissions)
}

// enableAuthorizationForReconcile turns Authorization Services on for a
// disabled application. An application that already has them enabled must
// carry a recorded resource server in the ownership set; otherwise it is foreign.
func (c *Client) enableAuthorizationForReconcile(ctx context.Context, model AuthorizationModel, owned AuthorizationManagedObjects, target authorizationReconcileTarget) error {
	if !target.enabled {
		return c.setAuthorizationEnabled(ctx, model.Realm, target.clientID, true)
	}
	if owned.ResourceServerID == "" {
		return fmt.Errorf("%w: authorization is already enabled for application %q", ErrAuthorizationOwnershipConflict, model.ApplicationRef)
	}
	return nil
}

// reconcileAuthorizationGraph converges scopes, resources, policies and
// permissions in dependency order, deletes only owned objects that are no
// longer desired, then journals the resulting ownership. Failures return the
// checkpointed progress so partially created objects stay recoverable.
func (c *Client) reconcileAuthorizationGraph(ctx context.Context, model AuthorizationModel, owned AuthorizationManagedObjects, target authorizationReconcileTarget) (AuthorizationState, error) {
	clientID := target.clientID
	progress := owned
	progress.ResourceServerID = clientID
	checkpoint := c.authorizationProgress(ctx, model, &progress)
	fail := func(err error) (AuthorizationState, error) {
		return AuthorizationState{ResourceServerID: clientID, ManagedObjects: progress}, err
	}
	base := authorizationBase(model.Realm, clientID)
	scopeRefs, scopeIDs, err := c.reconcileAuthorizationScopes(ctx, base, model.Scopes, owned.Scopes, checkpoint)
	if err != nil {
		return fail(err)
	}
	resourceRefs, resourceIDs, err := c.reconcileAuthorizationResources(ctx, base, model.Resources, scopeIDs, owned.Resources, checkpoint)
	if err != nil {
		return fail(err)
	}
	policyRefs, policiesByPermission, err := c.reconcileAuthorizationPolicies(ctx, base, model, owned.Policies, checkpoint)
	if err != nil {
		return fail(err)
	}
	permissionRefs, err := c.reconcileAuthorizationPermissions(ctx, base, model.Permissions, authorizationPermissionBindings{scopeIDs: scopeIDs, resourceIDs: resourceIDs, policyIDs: policiesByPermission}, owned.Permissions, checkpoint)
	if err != nil {
		return fail(err)
	}
	if err := c.deleteStaleAuthorizationGraph(ctx, base, owned, permissionRefs, policyRefs, resourceRefs, scopeRefs); err != nil {
		return fail(err)
	}

	result := AuthorizationState{ResourceServerID: clientID, ManagedObjects: AuthorizationManagedObjects{ResourceServerID: clientID, Scopes: scopeRefs, Resources: resourceRefs, Policies: policyRefs, Permissions: permissionRefs}}
	if err := c.saveAuthorizationOwnership(ctx, model, result.ManagedObjects); err != nil {
		return result, err
	}
	return result, nil
}

// deleteStaleAuthorizationGraph removes owned references that are no longer
// desired, in reverse dependency order. Only IDs present in the ownership set
// are ever candidates for deletion.
func (c *Client) deleteStaleAuthorizationGraph(ctx context.Context, base string, owned AuthorizationManagedObjects, permissionRefs, policyRefs, resourceRefs, scopeRefs []AuthorizationManagedReference) error {
	for _, stale := range []struct {
		collection string
		owned      []AuthorizationManagedReference
		keep       []AuthorizationManagedReference
	}{
		{collection: base + authorizationPermissionPath, owned: owned.Permissions, keep: permissionRefs},
		{collection: base + authorizationPolicyPath, owned: owned.Policies, keep: policyRefs},
		{collection: base + authorizationResourcePath, owned: owned.Resources, keep: resourceRefs},
		{collection: base + authorizationScopePath, owned: owned.Scopes, keep: scopeRefs},
	} {
		if err := c.deleteStaleAuthorizationRefs(ctx, stale.collection, stale.owned, keepAuthorizationIDs(stale.keep)); err != nil {
			return err
		}
	}
	return nil
}
