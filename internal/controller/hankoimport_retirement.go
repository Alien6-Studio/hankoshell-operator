package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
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
	retirementRole      = "RealmRole"
	retirementGroup     = "Group"
	retirementGroupRole = "GroupRole"

	retirementEligible = "Eligible"
	retirementBlocked  = "Blocked"
	retirementRetired  = "Retired"
	retirementAbsent   = "Absent"

	retirementReady = "RetirementReady"

	// maxRetirementMessage is the schema limit of a status message.
	maxRetirementMessage = 512
)

// errDeclarationsUnavailable stops a retirement before anything is deleted.
var errDeclarationsUnavailable = errors.New("declared roles and groups cannot be read")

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
	// planned holds what a dry run found eligible, so that the next objects are
	// examined as if it were already gone. A real run reads the provider instead.
	planned map[retirementKey]bool
}

type retirementKey struct{ realm, kind, name, group string }

func keyOf(target *hankoshv1alpha1.RetirementStatus) retirementKey {
	return retirementKey{target.Realm, target.Kind, target.Name, target.Group}
}

func (p *retirementPass) eligible(target *hankoshv1alpha1.RetirementStatus, message string) {
	settle(target, retirementEligible, message)
	p.planned[keyOf(target)] = true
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

	declared, err := r.retirementDeclarations(ctx, operation.Namespace)
	if err != nil {
		operation.Status.Retirements = retirementTargets(operation)
		return r.recordRetirement(ctx, operation, patch, fmt.Errorf("%w: %w", errDeclarationsUnavailable, err))
	}
	pass := retirementPass{kc: kc, declared: declared, dryRun: operation.Spec.DryRun, planned: map[retirementKey]bool{}}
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
	case errors.Is(passErr, errDeclarationsUnavailable):
		log.FromContext(ctx).Error(passErr, "retirement not started")
		setCondition(conditions, retirementReady, metav1.ConditionFalse, "DeclarationsUnavailable", "the operator cannot read the resources of this namespace, so nothing is deleted; check its rights on Hanko resources")
		result.RequeueAfter = requeueOnError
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

// run handles group roles, then groups, then roles, and children before parents,
// so that one operation can retire a whole leftover branch. On error it returns what is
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
	add := func(realm, kind, name, group string) {
		target := hankoshv1alpha1.RetirementStatus{Realm: realm, Kind: kind, Name: name, Group: group, State: retirementBlocked, Reason: "NotEvaluated", Message: "not evaluated yet"}
		for _, previous := range operation.Status.Retirements {
			if keyOf(&previous) == keyOf(&target) {
				target = previous
			}
		}
		targets = append(targets, target)
	}
	for _, entry := range operation.Spec.Retire {
		for _, grant := range entry.GroupRoles {
			add(entry.Realm, retirementGroupRole, grant.RealmRole, grant.Group)
		}
		groups := slices.Clone(entry.Groups)
		slices.SortStableFunc(groups, func(a, b string) int { return strings.Count(b, "/") - strings.Count(a, "/") })
		for _, path := range groups {
			add(entry.Realm, retirementGroup, path, "")
		}
		for _, role := range entry.RealmRoles {
			add(entry.Realm, retirementRole, role, "")
		}
	}
	return targets
}

func (p *retirementPass) retire(ctx context.Context, target *hankoshv1alpha1.RetirementStatus) error {
	if strings.EqualFold(target.Realm, "master") {
		block(target, "ProtectedRealm", "the master realm is never modified by a retirement")
		return nil
	}
	switch target.Kind {
	case retirementGroupRole:
		return p.retireGroupRole(ctx, target)
	case retirementGroup:
		return p.retireGroup(ctx, target)
	default:
		return p.retireRole(ctx, target)
	}
}

// blockedRole keeps a role that is protected or that a live resource declares.
func (p *retirementPass) blockedRole(target *hankoshv1alpha1.RetirementStatus) bool {
	switch {
	case isProviderManagedRole(target.Name) || isReservedAuthorityRole(target.Name):
		block(target, "ProtectedRole", "this role belongs to Keycloak or to the platform")
	case p.declared.roles[target.Realm][target.Name]:
		block(target, "StillDeclared", "a live resource still declares or references this role; remove it first")
	default:
		return false
	}
	return true
}

// retireGroupRole takes a role away from a group and deletes neither.
func (p *retirementPass) retireGroupRole(ctx context.Context, target *hankoshv1alpha1.RetirementStatus) error {
	if p.blockedRole(target) {
		return nil
	}
	group, err := p.namedGroup(ctx, target, target.Group)
	if err != nil || group == nil {
		return err
	}
	granted, blocked, err := p.blockedByAuthority(ctx, target, group)
	if blocked || err != nil {
		return err
	}
	index := slices.IndexFunc(granted, func(role keycloak.RealmRole) bool { return !role.ClientRole && role.Name == target.Name })
	if index < 0 {
		settle(target, retirementAbsent, "this group does not grant this role")
		return nil
	}
	if p.dryRun {
		p.eligible(target, "this group would lose this role; neither would be deleted")
		return nil
	}
	if err := p.kc.RemoveRealmRoleFromGroup(ctx, target.Realm, group.ID, granted[index]); err != nil {
		return fmt.Errorf("remove realm role from group: %w", err)
	}
	retired(target, "this group no longer grants this role")
	return nil
}

func (p *retirementPass) retireRole(ctx context.Context, target *hankoshv1alpha1.RetirementStatus) error {
	if p.blockedRole(target) {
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
	if blocked, err := p.blockedByRoleHolders(ctx, target, *role); blocked || err != nil {
		return err
	}
	if p.dryRun {
		p.eligible(target, "nothing uses this role once this operation is applied; it would be deleted")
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
	retired(target, "deleted from Keycloak")
	return nil
}

func (p *retirementPass) blockedByRoleHolders(ctx context.Context, target *hankoshv1alpha1.RetirementStatus, role keycloak.RealmRole) (bool, error) {
	users, err := p.kc.CountRealmRoleUsers(ctx, target.Realm, target.Name)
	if err != nil || blockedByCount(target, "UsersRemain", "user(s) still hold this role", users) {
		return err == nil, err
	}
	groups, truncated, err := p.kc.RealmRoleGroups(ctx, target.Realm, target.Name)
	if err != nil {
		return false, err
	}
	groups = slices.DeleteFunc(groups, func(path string) bool {
		return p.planned[retirementKey{target.Realm, retirementGroup, path, ""}] ||
			p.planned[retirementKey{target.Realm, retirementGroupRole, target.Name, path}]
	})
	if blockedByGroups(target, "GroupsRemain", "group(s) still grant this role", groups, truncated) {
		return true, nil
	}
	composites, err := p.kc.CountCompositeParents(ctx, target.Realm, role)
	if err != nil {
		return false, err
	}
	return blockedByCount(target, "CompositeRemain", "composite role(s) still include this role", composites), nil
}

// namedGroup resolves a group from its exact path. It returns nil once target
// says why there is no group to examine.
func (p *retirementPass) namedGroup(ctx context.Context, target *hankoshv1alpha1.RetirementStatus, path string) (*keycloak.Group, error) {
	group, err := p.kc.GetGroupByPath(ctx, target.Realm, path)
	if err != nil {
		return nil, p.missing(ctx, target, err)
	}
	if group.ID == "" || group.Path != path {
		block(target, "IdentityMismatch", "Keycloak returned another group for this path")
		return nil, nil
	}
	// The path lookup may omit attributes; ownership needs the full object.
	group, err = p.kc.GetGroup(ctx, target.Realm, group.ID)
	if err != nil {
		return nil, p.missing(ctx, target, err)
	}
	return group, nil
}

func (p *retirementPass) retireGroup(ctx context.Context, target *hankoshv1alpha1.RetirementStatus) error {
	group, err := p.namedGroup(ctx, target, target.Name)
	if err != nil || group == nil {
		return err
	}
	if _, blocked, err := p.blockedByAuthority(ctx, target, group); blocked || err != nil {
		return err
	}
	children, truncated, err := p.kc.GroupChildren(ctx, target.Realm, group.ID)
	if err != nil {
		return fmt.Errorf("read subgroups: %w", err)
	}
	children = slices.DeleteFunc(children, func(path string) bool {
		return p.planned[retirementKey{target.Realm, retirementGroup, path, ""}]
	})
	if blockedByGroups(target, "SubgroupsRemain", "subgroup(s) must be retired first or in the same operation", children, truncated) {
		return nil
	}
	members, err := p.kc.CountGroupMembers(ctx, target.Realm, group.ID)
	if err != nil {
		return err
	}
	if blockedByCount(target, "UsersRemain", "user(s) still belong to this group", members) {
		return nil
	}
	if p.dryRun {
		p.eligible(target, "nothing uses this group; it would be deleted")
		return nil
	}
	if err := p.kc.DeleteGroup(ctx, target.Realm, group.ID); err != nil {
		return fmt.Errorf("retire group: %w", err)
	}
	retired(target, "deleted from Keycloak")
	return nil
}

// blockedByAuthority keeps a group that a live organization owns or that grants
// a platform role. It also returns the roles the group grants.
func (p *retirementPass) blockedByAuthority(ctx context.Context, target *hankoshv1alpha1.RetirementStatus, group *keycloak.Group) ([]keycloak.RealmRole, bool, error) {
	for _, uid := range group.Attributes[organization.OwnerUID] {
		if p.declared.organizations[uid] {
			block(target, "StillDeclared", "a live HankoOrganization owns this group; change that resource instead")
			return nil, true, nil
		}
	}
	granted, err := p.kc.InventoryGroupRoles(ctx, target.Realm, group.ID)
	if err != nil {
		return nil, false, fmt.Errorf("read group roles: %w", err)
	}
	for _, role := range granted {
		if !role.ClientRole && isReservedAuthorityRole(role.Name) {
			block(target, "ProtectedRole", "this group grants a platform role")
			return nil, true, nil
		}
	}
	return granted, false, nil
}

func blockedByCount(target *hankoshv1alpha1.RetirementStatus, reason, noun string, holders keycloak.Holders) bool {
	if holders.Count == 0 {
		return false
	}
	block(target, reason, holderCount(holders)+" "+noun)
	target.Holders, target.HoldersTruncated = holders.Count, holders.Truncated
	return true
}

func holderCount(holders keycloak.Holders) string {
	if holders.Truncated {
		return fmt.Sprintf("more than %d", holders.Count)
	}
	return strconv.Itoa(holders.Count)
}

// blockedByGroups names the remaining groups, as far as the status field allows.
// A truncated list always blocks: the groups it leaves out are unknown.
func blockedByGroups(target *hankoshv1alpha1.RetirementStatus, reason, noun string, paths []string, truncated bool) bool {
	count := min(len(paths), keycloak.MaxReportedHolders)
	if truncated {
		count = keycloak.MaxReportedHolders
	}
	if !blockedByCount(target, reason, noun, keycloak.Holders{Count: count, Truncated: truncated}) {
		return false
	}
	message := []rune(target.Message + ": " + strings.Join(paths, ", "))
	if len(message) > maxRetirementMessage {
		message = append(message[:maxRetirementMessage-1], '…')
	}
	target.Message = string(message)
	return true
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
	*target = hankoshv1alpha1.RetirementStatus{Realm: target.Realm, Kind: target.Kind, Name: target.Name, Group: target.Group, State: state, Message: message}
}

func retired(target *hankoshv1alpha1.RetirementStatus, message string) {
	settle(target, retirementRetired, message)
	now := metav1.Now()
	target.RetiredAt = &now
}

func isProviderManagedRole(name string) bool {
	return strings.HasPrefix(name, "default-roles-") || name == "offline_access" || name == "uma_authorization"
}

// retirementDeclarations reads the namespace of the operation, the only one the
// operator watches and has rights on.
// A resource being deleted no longer counts, so that a retirement can release a
// HankoRole whose own cleanup is stuck on a remaining provider role.
func (r *HankoImportReconciler) retirementDeclarations(ctx context.Context, namespace string) (retirementDeclarations, error) {
	declared := retirementDeclarations{roles: map[string]map[string]bool{}, organizations: map[string]bool{}}
	var roles hankoshv1alpha1.HankoRoleList
	var realms hankoshv1alpha1.HankoRealmList
	var applications hankoshv1alpha1.HankoApplicationList
	var organizations hankoshv1alpha1.HankoOrganizationList
	for _, list := range []client.ObjectList{&roles, &realms, &applications, &organizations} {
		if err := r.importReader().List(ctx, list, client.InNamespace(namespace)); err != nil {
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
