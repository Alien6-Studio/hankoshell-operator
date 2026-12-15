package controller

import (
	"context"
	"time"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/adoption"
	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func organizationCheckpoint(attrs map[string][]string, org *api.HankoOrganization, receipt string) (acquired, safe bool) {
	if keycloak.OrganizationExactReceipt(attrs, org.Name, org.Namespace, string(org.UID), receipt) {
		return true, true
	}
	_, hasReceipt := attrs[adoption.ReceiptKey]
	return false, keycloak.OrganizationUnmarked(attrs) || !hasReceipt && keycloak.OrganizationOwned(attrs, org.Name, org.Namespace, string(org.UID))
}

func readOrganizationAcquisition(ctx context.Context, reader client.Reader, kc *keycloak.Client, org *api.HankoOrganization) (*keycloak.OrganizationOwnershipSnapshot, error) {
	path, _, _, err := organizationAdoptionPath(ctx, reader, kc, org)
	if err != nil {
		return nil, err
	}
	alias := ""
	if org.Spec.ParentRef == "" {
		alias = orgSlug(org)
	}
	return kc.ReadOrganizationOwnership(ctx, org.Spec.RealmRef, path, alias)
}

func (r *HankoOrganizationReconciler) reconcileOrganizationAcquisition(ctx context.Context, cached *api.HankoOrganization, writer *keycloak.Client) (bool, ctrl.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	reader := r.organizationReader()
	current := &api.HankoOrganization{}
	if err := reader.Get(ctx, client.ObjectKeyFromObject(cached), current); err != nil {
		return true, ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if current.UID != cached.UID || !acquisitionMetadataEqual(current, cached) {
		return true, ctrl.Result{RequeueAfter: requeueImmediately}, nil
	}
	if !current.DeletionTimestamp.IsZero() {
		return false, ctrl.Result{}, nil
	}
	approval, err := adoption.ParseApproval(current.Annotations)
	if err != nil {
		return adoptionResult(ctx, r.Client, current, nil, approval, "Conflict", "AdoptionApprovalRequired")
	}
	if effectiveOrganizationMode(current) == ModeManage {
		return r.organizationManageGate(ctx, current, writer, approval)
	}
	if !approval.Requested {
		return false, ctrl.Result{}, nil
	}
	return r.acquireOrganization(ctx, reader, current, writer, approval)
}

// organizationAcquisition carries the fixed inputs of one acquisition run.
type organizationAcquisition struct {
	r        *HankoOrganizationReconciler
	reader   client.Reader
	current  *api.HankoOrganization
	writer   *keycloak.Client
	observer *keycloak.Client
	approval adoption.Approval
	receipt  string
}

// result records the adoption outcome of the run.
func (a *organizationAcquisition) result(ctx context.Context, candidate *api.AdoptionCandidateStatus, state, reason string) (bool, ctrl.Result, error) {
	return adoptionResult(ctx, a.r.Client, a.current, candidate, a.approval, state, reason)
}

// acquireOrganization marks the group and native organization with the
// adoption receipt after the approval and every fresh observation agree.
func (r *HankoOrganizationReconciler) acquireOrganization(ctx context.Context, reader client.Reader, current *api.HankoOrganization, writer *keycloak.Client, approval adoption.Approval) (bool, ctrl.Result, error) {
	run := &organizationAcquisition{r: r, reader: reader, current: current, writer: writer, approval: approval}
	before, reason := run.prepare(ctx)
	if reason != "" {
		return run.result(ctx, nil, "Conflict", reason)
	}
	groupAcquired, nativeAcquired, safe := organizationAcquisitionState(before, current, run.receipt)
	if !safe {
		return run.result(ctx, nil, "Conflict", "AdoptionOwnershipConflict")
	}
	candidate := readTargetCandidate(ctx, r.Client, reader, current, true)
	if reason := adoptionCandidateFailure(candidate, approval); reason != "" {
		state, reason := organizationRejectionOutcome(groupAcquired || before.Organization != nil && nativeAcquired, reason)
		return run.result(ctx, candidate, state, reason)
	}
	if groupAcquired && nativeAcquired {
		return run.result(ctx, candidate, "Verified", "AdoptionVerified")
	}
	if !organizationWriterMatches(ctx, writer, current, candidate) {
		return run.result(ctx, candidate, "Conflict", "AdoptionIdentityChanged")
	}
	return run.acquireRemaining(ctx, before, groupAcquired, nativeAcquired)
}

// acquireRemaining marks every part that does not carry the receipt yet and
// verifies the final candidate.
func (a *organizationAcquisition) acquireRemaining(ctx context.Context, before *keycloak.OrganizationOwnershipSnapshot, groupAcquired, nativeAcquired bool) (bool, ctrl.Result, error) {
	for _, native := range []bool{false, true} {
		if !native && groupAcquired || native && nativeAcquired {
			continue
		}
		after, loopCandidate, state, reason := a.acquireCheckpoint(ctx, before, native)
		if reason != "" {
			return a.result(ctx, loopCandidate, state, reason)
		}
		before = after
	}
	verified := readTargetCandidate(ctx, a.r.Client, a.reader, a.current, true)
	if adoptionCandidateFailure(verified, a.approval) != "" {
		return a.result(ctx, verified, "Partial", "AdoptionPartial")
	}
	return a.result(ctx, verified, "Verified", "AdoptionVerified")
}

// prepare resolves the source, the observer and the receipt of the run and
// reads the first ownership snapshot. A non-empty reason reports a failure.
func (a *organizationAcquisition) prepare(ctx context.Context) (*keycloak.OrganizationOwnershipSnapshot, string) {
	source, err := resolveAdoptionSource(ctx, a.reader, a.current)
	if err != nil {
		return nil, "AdoptionIdentityChanged"
	}
	a.observer, err = buildKCClientForInstance(ctx, a.reader, source, false)
	if err != nil || a.writer == nil {
		return nil, "AdoptionIncomplete"
	}
	a.observer.RestrictToInventory()
	before, err := readOrganizationAcquisition(ctx, a.reader, a.observer, a.current)
	if err != nil {
		return nil, "AdoptionIncomplete"
	}
	a.receipt, err = (adoption.Receipt{ContractVersion: adoption.Version, TargetKind: "HankoOrganization", TargetUID: string(a.current.UID), CandidateHash: a.approval.CandidateHash}).Canonical()
	if err != nil {
		return nil, "AdoptionApprovalRequired"
	}
	return before, ""
}

// organizationRejectionOutcome maps a rejected candidate to a partial outcome
// when some part is already acquired, and to a conflict otherwise.
func organizationRejectionOutcome(partial bool, reason string) (string, string) {
	if partial {
		return "Partial", "AdoptionPartial"
	}
	return "Conflict", reason
}

// organizationAcquisitionState reports which parts already carry the receipt
// and whether the observed ownership is safe to continue from.
func organizationAcquisitionState(before *keycloak.OrganizationOwnershipSnapshot, current *api.HankoOrganization, receipt string) (groupAcquired, nativeAcquired, safe bool) {
	groupAcquired, safe = organizationCheckpoint(before.Group.Attributes, current, receipt)
	nativeAcquired = before.Organization == nil
	if safe && before.Organization != nil {
		nativeAcquired, safe = organizationCheckpoint(before.Organization.Attributes, current, receipt)
	}
	return groupAcquired, nativeAcquired, safe
}

// organizationWriterMatches checks that the writer reaches the origin and realm
// recorded in the approved candidate.
func organizationWriterMatches(ctx context.Context, writer *keycloak.Client, current *api.HankoOrganization, candidate *api.AdoptionCandidateStatus) bool {
	origin, err := adoptionEndpointOrigin(writer.BaseURL())
	realm, realmErr := writer.GetRealm(ctx, current.Spec.RealmRef)
	return err == nil && realmErr == nil && origin == candidate.ProviderIdentity.Origin && realm.ID == candidate.ProviderIdentity.RealmID
}

// organizationCheckpointAttributes selects the attributes of the group or of
// the native organization.
func organizationCheckpointAttributes(snapshot *keycloak.OrganizationOwnershipSnapshot, native bool) map[string][]string {
	if native {
		return snapshot.Organization.Attributes
	}
	return snapshot.Group.Attributes
}

// acquireCheckpoint marks one part and verifies the marking by an independent
// read. Every remaining checkpoint has independent fresh writer/read-only
// observations, target checks and canonical candidate recomputation. A
// non-empty reason reports a failure with its state and candidate.
func (a *organizationAcquisition) acquireCheckpoint(ctx context.Context, before *keycloak.OrganizationOwnershipSnapshot, native bool) (*keycloak.OrganizationOwnershipSnapshot, *api.AdoptionCandidateStatus, string, string) {
	current := a.current
	candidate := readTargetCandidate(ctx, a.r.Client, a.reader, current, true)
	fresh, err := readOrganizationAcquisition(ctx, a.reader, a.writer, current)
	if err != nil || !before.SameSemantics(fresh) || adoptionCandidateFailure(candidate, a.approval) != "" || !acquisitionTargetUnchanged(ctx, a.reader, current) {
		return nil, candidate, "Partial", "AdoptionPartial"
	}
	if validateOrganizationAuthorityRoles(current, a.r.ProtectedRealm) != nil || validateOrganizationEffectiveAuthorityRoles(ctx, current, a.r.ProtectedRealm, a.writer) != nil || validateExistingOrganizationGroupAuthority(ctx, current, a.r.ProtectedRealm, a.writer, &fresh.Group) != nil {
		return nil, candidate, "Conflict", "AdoptionOwnershipConflict"
	}
	acquired, safe := organizationCheckpoint(organizationCheckpointAttributes(fresh, native), current, a.receipt)
	if !safe {
		return nil, candidate, "Conflict", "AdoptionOwnershipConflict"
	}
	if !acquired {
		_ = a.writer.MarkOrganizationMemberAdoption(ctx, current.Spec.RealmRef, fresh, native, keycloak.OrganizationAdopter{
			Name: current.Name, Namespace: current.Namespace, UID: string(current.UID), Receipt: a.receipt,
		})
	}
	after, err := readOrganizationAcquisition(ctx, a.reader, a.observer, current)
	if err != nil || !before.SameSemantics(after) || !acquisitionTargetUnchanged(ctx, a.reader, current) {
		return nil, candidate, "Partial", "AdoptionPartial"
	}
	acquired, safe = organizationCheckpoint(organizationCheckpointAttributes(after, native), current, a.receipt)
	if !acquired || !safe {
		return nil, candidate, "Partial", "AdoptionPartial"
	}
	return after, candidate, "", ""
}

// organizationGateOutcome is a final result of the manage gate.
type organizationGateOutcome struct {
	handled bool
	result  ctrl.Result
	err     error
}

func organizationGateOf(handled bool, result ctrl.Result, err error) *organizationGateOutcome {
	return &organizationGateOutcome{handled, result, err}
}

// The native root is checked before group lookup, preserving the existing
// collision boundary in the protected realm. Read failures hold reconciliation.
func (r *HankoOrganizationReconciler) organizationManageGate(ctx context.Context, org *api.HankoOrganization, kc *keycloak.Client, approval adoption.Approval) (bool, ctrl.Result, error) {
	if org.Spec.ParentRef == "" {
		if gate := r.organizationRootGate(ctx, org, kc, approval); gate != nil {
			return gate.handled, gate.result, gate.err
		}
	}
	path, _, _, err := organizationAdoptionPath(ctx, r.organizationReader(), kc, org)
	if err != nil {
		return r.organizationGateFail(ctx, org, err)
	}
	group, err := kc.GetGroupByPath(ctx, org.Spec.RealmRef, path)
	if err != nil && !keycloak.IsNotFound(err) {
		return r.organizationGateFail(ctx, org, err)
	}
	if group != nil && len(group.Attributes[adoption.ReceiptKey]) != 0 {
		return r.authorizeAdoptedOrganizationManage(ctx, org, kc, approval)
	}
	if approval.Requested {
		return adoptionResult(ctx, r.Client, org, nil, approval, "Conflict", "AdoptionUnsupported")
	}
	return false, ctrl.Result{}, nil
}

// organizationGateFail records a provider read failure of the manage gate.
func (r *HankoOrganizationReconciler) organizationGateFail(ctx context.Context, org *api.HankoOrganization, err error) (bool, ctrl.Result, error) {
	result, failure := r.recordOrganizationProviderSecurityError(ctx, org, client.MergeFrom(org.DeepCopy()), err)
	return true, result, failure
}

// organizationRootGate checks the native root organization; a nil outcome
// means the gate continues with the group lookup.
func (r *HankoOrganizationReconciler) organizationRootGate(ctx context.Context, org *api.HankoOrganization, kc *keycloak.Client, approval adoption.Approval) *organizationGateOutcome {
	native, err := kc.GetOrganizationByAlias(ctx, org.Spec.RealmRef, orgSlug(org))
	if err != nil && !r.organizationRootReadTolerated(ctx, org, err) {
		return organizationGateOf(r.organizationGateFail(ctx, org, err))
	}
	if native != nil && len(native.Attributes[adoption.ReceiptKey]) != 0 {
		return organizationGateOf(r.authorizeAdoptedOrganizationManage(ctx, org, kc, approval))
	}
	if native != nil && !keycloak.OrganizationOwned(native.Attributes, org.Name, org.Namespace, string(org.UID)) {
		return organizationGateOf(r.organizationGateFail(ctx, org, errRootOrganizationOwnership))
	}
	return nil
}

// organizationRootReadTolerated reports whether a failed root read may be
// ignored. Ordinary Hanko-created realms may initialize the optional feature.
// External realms and receipt-backed groups still fail before writes.
func (r *HankoOrganizationReconciler) organizationRootReadTolerated(ctx context.Context, org *api.HankoOrganization, err error) bool {
	var realm api.HankoRealm
	realmErr := r.organizationReader().Get(ctx, client.ObjectKey{Namespace: org.Namespace, Name: org.Spec.RealmRef}, &realm)
	return !(!keycloak.IsNotFound(err) || realmErr != nil && client.IgnoreNotFound(realmErr) != nil || realmErr == nil && isImported(realm.Labels)) //nolint:staticcheck // QF1001: the negated guard mirrors the refusal condition.
}

func (r *HankoOrganizationReconciler) authorizeAdoptedOrganizationManage(ctx context.Context, org *api.HankoOrganization, kc *keycloak.Client, approval adoption.Approval) (bool, ctrl.Result, error) {
	if org.Spec.Mode != ModeManage || isImported(org.Labels) {
		return adoptionResult(ctx, r.Client, org, nil, approval, "Conflict", "ExplicitManageRequired")
	}
	s, err := readOrganizationAcquisition(ctx, r.organizationReader(), kc, org)
	if err != nil {
		return adoptionResult(ctx, r.Client, org, nil, approval, "Conflict", "AdoptionIncomplete")
	}
	values := s.Group.Attributes[adoption.ReceiptKey]
	if len(values) != 1 {
		return adoptionResult(ctx, r.Client, org, nil, approval, "Partial", "AdoptionPartial")
	}
	proof, err := adoption.ParseReceipt(values[0])
	if err != nil || proof.TargetKind != "HankoOrganization" || proof.TargetUID != string(org.UID) || !keycloak.OrganizationExactReceipt(s.Group.Attributes, org.Name, org.Namespace, string(org.UID), values[0]) || s.Organization != nil && !keycloak.OrganizationExactReceipt(s.Organization.Attributes, org.Name, org.Namespace, string(org.UID), values[0]) {
		return adoptionResult(ctx, r.Client, org, nil, approval, "Conflict", "AdoptionOwnershipConflict")
	}
	if !s.QualifiedRoots() || !keycloak.OrganizationAttributesQualified(s.Group.Attributes) || s.Organization != nil && !keycloak.OrganizationAttributesQualified(s.Organization.Attributes) {
		return adoptionResult(ctx, r.Client, org, nil, approval, "Conflict", "ManagePreservationUnqualified")
	}
	_, parentID, _, err := organizationAdoptionPath(ctx, r.organizationReader(), kc, org)
	if err != nil || parentID != s.ParentID || !acquisitionTargetUnchanged(ctx, r.organizationReader(), org) {
		return adoptionResult(ctx, r.Client, org, nil, approval, "Conflict", "AdoptionIdentityChanged")
	}
	return false, ctrl.Result{}, nil
}
