package controller

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hankoshv1alpha1 "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/iamcontract"
	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
	"github.com/Alien6-Studio/hankoshell-operator/internal/organization"
)

const (
	retirementRole  = "RealmRole"
	retirementGroup = "Group"

	retirementEligible = "Eligible"
	retirementBlocked  = "Blocked"
	retirementRetired  = "Retired"
	retirementAbsent   = "Absent"

	retirementReady = "RetirementReady"
)

// retirementDeclarations indexes what live resources still declare.
type retirementDeclarations struct {
	roles         map[string]map[string]bool // realm -> role name
	organizations map[string]bool            // HankoOrganization UID
}

func (d *retirementDeclarations) addRoles(realm string, names ...string) {
	if d.roles[realm] == nil {
		d.roles[realm] = map[string]bool{}
	}
	for _, name := range names {
		if name != "" {
			d.roles[realm][name] = true
		}
	}
}

// retirementPass evaluates and retires the named objects of one reconcile.
type retirementPass struct {
	kc       *keycloak.Client
	declared retirementDeclarations
	dryRun   bool
}

// reconcileRetirement deletes the named leftover roles and groups once nothing
// uses or declares them. It never touches an object that spec does not name.
func (r *HankoImportReconciler) reconcileRetirement(ctx context.Context, operation *hankoshv1alpha1.HankoImport) (ctrl.Result, error) {
	patch := client.MergeFromWithOptions(operation.DeepCopy(), client.MergeFromWithOptimisticLock{})
	kc, err := r.sourceKeycloakClient(ctx, operation, patch)
	if err != nil || kc == nil {
		return ctrl.Result{}, err
	}
	// This conditional write rejects an operation edited or deleted meanwhile,
	// before anything is removed from the provider.
	operation.Status.Phase = "Applying"
	if err := r.Status().Patch(ctx, operation, patch); err != nil {
		return ctrl.Result{}, fmt.Errorf("checkpoint retirement: %w", err)
	}
	patch = client.MergeFromWithOptions(operation.DeepCopy(), client.MergeFromWithOptimisticLock{})

	declared, err := r.retirementDeclarations(ctx)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("list declared roles and groups: %w", err)
	}
	pass := retirementPass{kc: kc, declared: declared, dryRun: operation.Spec.DryRun}
	results, passErr := pass.run(ctx, operation)
	operation.Status.Retirements = results
	return r.recordRetirement(ctx, operation, patch, passErr)
}

func (r *HankoImportReconciler) recordRetirement(ctx context.Context, operation *hankoshv1alpha1.HankoImport, patch client.Patch, passErr error) (ctrl.Result, error) {
	blocked := 0
	for _, result := range operation.Status.Retirements {
		if result.State == retirementBlocked {
			blocked++
		}
	}
	result := ctrl.Result{}
	conditions := &operation.Status.Conditions
	switch {
	case passErr != nil:
		log.FromContext(ctx).Error(iamcontract.SafeError(passErr), "retirement pass interrupted")
		setCondition(conditions, retirementReady, metav1.ConditionFalse, "ProviderUnavailable", "Keycloak refused or failed a call; nothing further is deleted until the next attempt")
		result.RequeueAfter = requeueOnError
	case blocked > 0 && !operation.Spec.DryRun:
		setCondition(conditions, retirementReady, metav1.ConditionFalse, "RetirementBlocked", fmt.Sprintf("%d object(s) are still used, declared or protected; see status.retirements", blocked))
		result.RequeueAfter = requeueWithJitter()
	default:
		now := metav1.Now()
		operation.Status.Phase = "Done"
		operation.Status.CompletedAt = &now
		reason, message := "Completed", "every named object is absent from Keycloak"
		if operation.Spec.DryRun {
			reason, message = "DryRunCompleted", fmt.Sprintf("dry run: nothing deleted, %d object(s) blocked; see status.retirements", blocked)
		}
		setCondition(conditions, retirementReady, metav1.ConditionTrue, reason, message)
	}
	// A deletion may have used the whole budget of this pass: still record it.
	statusCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := r.Status().Patch(statusCtx, operation, patch); err != nil {
		return ctrl.Result{}, fmt.Errorf("record retirement: %w", err)
	}
	return result, nil
}

// run handles groups before roles, and children before parents, so that one
// operation can retire a whole leftover branch. On error it returns what is
// known so far, including deletions already made.
func (p *retirementPass) run(ctx context.Context, operation *hankoshv1alpha1.HankoImport) ([]hankoshv1alpha1.RetirementStatus, error) {
	results := retirementTargets(operation)
	for i := range results {
		if results[i].State == retirementRetired {
			continue
		}
		if err := p.retire(ctx, &results[i]); err != nil {
			return results, err
		}
	}
	return results, nil
}

func retirementTargets(operation *hankoshv1alpha1.HankoImport) []hankoshv1alpha1.RetirementStatus {
	var targets []hankoshv1alpha1.RetirementStatus
	add := func(realm, kind, name string) {
		target := hankoshv1alpha1.RetirementStatus{Realm: realm, Kind: kind, Name: name, State: retirementBlocked, Reason: "NotEvaluated", Message: "not evaluated yet"}
		for _, previous := range operation.Status.Retirements {
			if previous.Realm == realm && previous.Kind == kind && previous.Name == name {
				target = previous
			}
		}
		targets = append(targets, target)
	}
	for _, entry := range operation.Spec.Retire {
		groups := slices.Clone(entry.Groups)
		slices.SortStableFunc(groups, func(a, b string) int { return strings.Count(b, "/") - strings.Count(a, "/") })
		for _, path := range groups {
			add(entry.Realm, retirementGroup, path)
		}
		for _, role := range entry.RealmRoles {
			add(entry.Realm, retirementRole, role)
		}
	}
	return targets
}

func (p *retirementPass) retire(ctx context.Context, target *hankoshv1alpha1.RetirementStatus) error {
	if strings.EqualFold(target.Realm, "master") {
		block(target, "ProtectedRealm", "the master realm is never modified by a retirement")
		return nil
	}
	if target.Kind == retirementGroup {
		return p.retireGroup(ctx, target)
	}
	return p.retireRole(ctx, target)
}

func (p *retirementPass) retireRole(ctx context.Context, target *hankoshv1alpha1.RetirementStatus) error {
	if isProviderManagedRole(target.Name) || isReservedAuthorityRole(target.Name) {
		block(target, "ProtectedRole", "this role belongs to Keycloak or to the platform")
		return nil
	}
	if p.declared.roles[target.Realm][target.Name] {
		block(target, "StillDeclared", "a live resource still declares or references this role; remove it first")
		return nil
	}
	role, err := p.kc.GetRealmRole(ctx, target.Realm, target.Name)
	if err != nil {
		return p.missing(ctx, target, err)
	}
	if role.ID == "" || role.Name != target.Name {
		block(target, "IdentityMismatch", "Keycloak returned another role for this name")
		return nil
	}
	checks := []retirementCheck{
		{"UsersRemain", "user(s) still hold this role", func() (keycloak.Holders, error) {
			return p.kc.CountRealmRoleUsers(ctx, target.Realm, target.Name)
		}},
		{"GroupsRemain", "group(s) still grant this role", func() (keycloak.Holders, error) {
			return p.kc.CountRealmRoleGroups(ctx, target.Realm, target.Name)
		}},
		{"CompositeRemain", "composite role(s) still include this role", func() (keycloak.Holders, error) {
			return p.kc.CountCompositeParents(ctx, target.Realm, *role)
		}},
	}
	if blocked, err := blockedByHolders(target, checks); blocked || err != nil {
		return err
	}
	if p.dryRun {
		settle(target, retirementEligible, "nothing uses this role; it would be deleted")
		return nil
	}
	// The checks take time: delete only the role that was examined.
	current, err := p.kc.GetRealmRole(ctx, target.Realm, target.Name)
	if err != nil {
		return p.missing(ctx, target, err)
	}
	if current.ID != role.ID {
		block(target, "Replaced", "the role was replaced during the checks; it will be examined again")
		return nil
	}
	if err := p.kc.DeleteRealmRole(ctx, target.Realm, target.Name); err != nil {
		return fmt.Errorf("retire realm role: %w", err)
	}
	retired(target)
	return nil
}

func (p *retirementPass) retireGroup(ctx context.Context, target *hankoshv1alpha1.RetirementStatus) error {
	group, err := p.kc.GetGroupByPath(ctx, target.Realm, target.Name)
	if err != nil {
		return p.missing(ctx, target, err)
	}
	if group.ID == "" || group.Path != target.Name {
		block(target, "IdentityMismatch", "Keycloak returned another group for this path")
		return nil
	}
	// The path lookup may omit attributes; ownership needs the full object.
	group, err = p.kc.GetGroup(ctx, target.Realm, group.ID)
	if err != nil {
		return p.missing(ctx, target, err)
	}
	if blocked, err := p.blockedByAuthority(ctx, target, group); blocked || err != nil {
		return err
	}
	children, err := p.kc.HasGroupChildren(ctx, target.Realm, group.ID)
	if err != nil {
		return fmt.Errorf("read subgroups: %w", err)
	}
	if children {
		block(target, "SubgroupsRemain", "this group still has subgroups; retire them first or in the same operation")
		return nil
	}
	checks := []retirementCheck{{"UsersRemain", "user(s) still belong to this group", func() (keycloak.Holders, error) {
		return p.kc.CountGroupMembers(ctx, target.Realm, group.ID)
	}}}
	if blocked, err := blockedByHolders(target, checks); blocked || err != nil {
		return err
	}
	if p.dryRun {
		settle(target, retirementEligible, "nothing uses this group; it would be deleted")
		return nil
	}
	if err := p.kc.DeleteGroup(ctx, target.Realm, group.ID); err != nil {
		return fmt.Errorf("retire group: %w", err)
	}
	retired(target)
	return nil
}

// blockedByAuthority keeps a group that a live organization owns or that grants
// a platform role.
func (p *retirementPass) blockedByAuthority(ctx context.Context, target *hankoshv1alpha1.RetirementStatus, group *keycloak.Group) (bool, error) {
	for _, uid := range group.Attributes[organization.OwnerUID] {
		if p.declared.organizations[uid] {
			block(target, "StillDeclared", "a live HankoOrganization owns this group; delete that resource instead")
			return true, nil
		}
	}
	granted, err := p.kc.InventoryGroupRoles(ctx, target.Realm, group.ID)
	if err != nil {
		return false, fmt.Errorf("read group roles: %w", err)
	}
	for _, role := range granted {
		if !role.ClientRole && isReservedAuthorityRole(role.Name) {
			block(target, "ProtectedRole", "this group grants a platform role")
			return true, nil
		}
	}
	return false, nil
}

type retirementCheck struct {
	reason string
	noun   string
	count  func() (keycloak.Holders, error)
}

func blockedByHolders(target *hankoshv1alpha1.RetirementStatus, checks []retirementCheck) (bool, error) {
	for _, check := range checks {
		holders, err := check.count()
		if err != nil {
			return false, err
		}
		if holders.Count == 0 {
			continue
		}
		prefix := ""
		if holders.Truncated {
			prefix = "more than "
		}
		block(target, check.reason, fmt.Sprintf("%s%d %s", prefix, holders.Count, check.noun))
		target.Holders, target.HoldersTruncated = holders.Count, holders.Truncated
		return true, nil
	}
	return false, nil
}

// missing separates an absent object from an absent realm, so that a misspelled
// realm is never reported as a completed cleanup.
func (p *retirementPass) missing(ctx context.Context, target *hankoshv1alpha1.RetirementStatus, cause error) error {
	if !keycloak.IsNotFound(cause) {
		return cause
	}
	if _, err := p.kc.GetRealm(ctx, target.Realm); err != nil {
		if !keycloak.IsNotFound(err) {
			return fmt.Errorf("read realm: %w", err)
		}
		block(target, "RealmNotFound", "this realm does not exist in Keycloak")
		return nil
	}
	settle(target, retirementAbsent, "not present in Keycloak")
	return nil
}

func block(target *hankoshv1alpha1.RetirementStatus, reason, message string) {
	settle(target, retirementBlocked, message)
	target.Reason = reason
}

func settle(target *hankoshv1alpha1.RetirementStatus, state, message string) {
	*target = hankoshv1alpha1.RetirementStatus{Realm: target.Realm, Kind: target.Kind, Name: target.Name, State: state, Message: message}
}

func retired(target *hankoshv1alpha1.RetirementStatus) {
	settle(target, retirementRetired, "deleted from Keycloak")
	now := metav1.Now()
	target.RetiredAt = &now
}

func isProviderManagedRole(name string) bool {
	return strings.HasPrefix(name, "default-roles-") || name == "offline_access" || name == "uma_authorization"
}

// retirementDeclarations reads every namespace: realms are shared between them.
// A resource being deleted no longer counts, so that a retirement can release a
// HankoRole whose own cleanup is stuck on a remaining provider role.
func (r *HankoImportReconciler) retirementDeclarations(ctx context.Context) (retirementDeclarations, error) {
	declared := retirementDeclarations{roles: map[string]map[string]bool{}, organizations: map[string]bool{}}
	var roles hankoshv1alpha1.HankoRoleList
	var realms hankoshv1alpha1.HankoRealmList
	var applications hankoshv1alpha1.HankoApplicationList
	var organizations hankoshv1alpha1.HankoOrganizationList
	for _, list := range []client.ObjectList{&roles, &realms, &applications, &organizations} {
		if err := r.importReader().List(ctx, list); err != nil {
			return declared, err
		}
	}
	for i := range roles.Items {
		if role := &roles.Items[i]; role.DeletionTimestamp.IsZero() {
			declared.addRoles(role.Spec.RealmRef, role.Spec.Name)
			declared.addRoles(role.Spec.RealmRef, role.Spec.Composites...)
		}
	}
	for i := range realms.Items {
		if realm := &realms.Items[i]; realm.DeletionTimestamp.IsZero() {
			declared.addRealm(realm)
		}
	}
	for i := range applications.Items {
		if application := &applications.Items[i]; application.DeletionTimestamp.IsZero() {
			declared.addApplication(application)
		}
	}
	for i := range organizations.Items {
		// An organization being deleted still removes its own group.
		declared.organizations[string(organizations.Items[i].UID)] = true
		if organizations.Items[i].DeletionTimestamp.IsZero() {
			declared.addRoles(organizations.Items[i].Spec.RealmRef, organizations.Items[i].Spec.Roles...)
		}
	}
	return declared, nil
}

func (d *retirementDeclarations) addApplication(application *hankoshv1alpha1.HankoApplication) {
	d.addRoles(application.Spec.RealmRef, application.Spec.RealmRoleScopes...)
	d.addRoles(application.Spec.RealmRef, application.Spec.ServiceAccountRealmRoles...)
	for _, mapping := range application.Spec.IdentityMappings {
		d.addRoles(application.Spec.RealmRef, mapping.Target.RealmRole)
	}
}

func (d *retirementDeclarations) addRealm(realm *hankoshv1alpha1.HankoRealm) {
	for _, role := range realm.Spec.Roles {
		d.addRoles(realm.Name, role.Name)
	}
	for _, provider := range realm.Spec.IdentityProviders {
		for _, mapper := range provider.Mappers {
			d.addRoles(realm.Name, mapper.Config["role"])
		}
	}
}
