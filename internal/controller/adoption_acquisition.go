package controller

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"time"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/adoption"
	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type adoptionGuard func(context.Context, client.Object, *keycloak.Client) error

// Acquisition is a separate Observe transaction. Status is output only. A
// provider receipt can recover a lost PUT acknowledgement or status patch, but
// cannot authorize semantic reconciliation or deletion.
func reconcileOwnershipAcquisition(ctx context.Context, kube client.Client, reader client.Reader, cached client.Object, writer *keycloak.Client, guard adoptionGuard) (bool, ctrl.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if reader == nil {
		reader = kube
	}
	current, handled, result, err := loadAcquisitionTarget(ctx, reader, cached)
	if current == nil {
		return handled, result, err
	}
	approval, err := adoption.ParseApproval(current.GetAnnotations())
	if err != nil {
		reason := "AdoptionApprovalRequired"
		if errors.Is(err, adoption.ErrApprovalConflict) {
			reason = "AdoptionApprovalConflict"
		}
		return adoptionResult(ctx, kube, current, nil, approval, "Conflict", reason)
	}
	tx := &acquisitionTx{kube: kube, reader: reader, writer: writer, guard: guard, current: current, approval: approval}
	// The durable provider checkpoint replaces approval/source metadata after
	// acquisition. Manage still requires explicit consent and current proof.
	if targetAdoptionMode(current) == ModeManage {
		return tx.manage(ctx)
	}
	if !approval.Requested {
		return false, ctrl.Result{}, nil
	}
	return tx.acquire(ctx)
}

// loadAcquisitionTarget re-reads the uncached target. A nil object means the
// transaction is already decided and the remaining results are final.
func loadAcquisitionTarget(ctx context.Context, reader client.Reader, cached client.Object) (client.Object, bool, ctrl.Result, error) {
	current, ok := cached.DeepCopyObject().(client.Object)
	if !ok {
		return nil, true, ctrl.Result{}, errAdoptionIdentity
	}
	if err := reader.Get(ctx, client.ObjectKeyFromObject(cached), current); err != nil {
		return nil, true, ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if current.GetUID() != cached.GetUID() {
		return nil, true, ctrl.Result{RequeueAfter: requeueImmediately}, nil
	}
	if !acquisitionMetadataEqual(current, cached) {
		return nil, true, ctrl.Result{RequeueAfter: requeueImmediately}, nil
	}
	if !current.GetDeletionTimestamp().IsZero() {
		return nil, false, ctrl.Result{}, nil
	}
	return current, false, ctrl.Result{}, nil
}

// acquisitionTx carries the fixed inputs of one ownership acquisition.
type acquisitionTx struct {
	kube     client.Client
	reader   client.Reader
	writer   *keycloak.Client
	guard    adoptionGuard
	current  client.Object
	approval adoption.Approval
}

func (t *acquisitionTx) result(ctx context.Context, candidate *api.AdoptionCandidateStatus, state, reason string) (bool, ctrl.Result, error) {
	return adoptionResult(ctx, t.kube, t.current, candidate, t.approval, state, reason)
}

func (t *acquisitionTx) guardFails(ctx context.Context) bool {
	return t.guard != nil && t.guard(ctx, t.current, t.writer) != nil
}

func (t *acquisitionTx) manage(ctx context.Context) (bool, ctrl.Result, error) {
	if t.writer == nil {
		return false, ctrl.Result{}, nil
	}
	s, readErr := readAcquisitionSnapshot(ctx, t.writer, t.current)
	if readErr != nil {
		if t.approval.Requested {
			return t.result(ctx, nil, "Conflict", "AdoptionIncomplete")
		}
		return false, ctrl.Result{}, nil
	}
	if s.receiptPresent() {
		return t.manageWithReceipt(ctx, s)
	}
	if t.approval.Requested {
		return t.result(ctx, nil, "Conflict", "AdoptionUnsupported")
	}
	return false, ctrl.Result{}, nil
}

func (t *acquisitionTx) manageWithReceipt(ctx context.Context, s *acquisitionSnapshot) (bool, ctrl.Result, error) {
	if !explicitLeafManage(t.current) || !s.manageQualified(t.current) {
		return t.result(ctx, nil, "Conflict", "ManagePreservationUnqualified")
	}
	if !acquisitionTargetUnchanged(ctx, t.reader, t.current) || t.guardFails(ctx) {
		return t.result(ctx, nil, "Conflict", "AdoptionOwnershipConflict")
	}
	if handled, result, err := recoverManagedAdoptionStatus(ctx, t.kube, t.current, s); handled || err != nil {
		return handled, result, err
	}
	return false, ctrl.Result{}, nil
}

func (t *acquisitionTx) acquire(ctx context.Context) (bool, ctrl.Result, error) {
	source, err := resolveAdoptionSource(ctx, t.reader, t.current)
	if err != nil {
		return t.result(ctx, nil, "Conflict", "AdoptionIdentityChanged")
	}
	observer, err := buildKCClientForInstance(ctx, t.reader, source, false)
	if err != nil || t.writer == nil {
		return t.result(ctx, nil, "Conflict", "AdoptionIncomplete")
	}
	observer.RestrictToInventory()
	before, err := readAcquisitionSnapshot(ctx, observer, t.current)
	if err != nil {
		return t.result(ctx, nil, "Conflict", "AdoptionIncomplete")
	}
	receipt, _ := (adoption.Receipt{ContractVersion: adoption.Version, TargetKind: adoptionTargetKind(t.current), TargetUID: string(t.current.GetUID()), CandidateHash: t.approval.CandidateHash}).Canonical()
	recovering := before.exactReceipt(t.current, receipt)
	if state, reason := t.preflightRefusal(before, recovering); reason != "" {
		return t.result(ctx, nil, state, reason)
	}
	candidate := readTargetCandidate(ctx, t.kube, t.reader, t.current, recovering)
	if reason := adoptionCandidateFailure(candidate, t.approval); reason != "" {
		state := "Conflict"
		if recovering {
			state, reason = "Partial", "AdoptionPartial"
		}
		return t.result(ctx, candidate, state, reason)
	}
	if recovering {
		return t.result(ctx, candidate, "Verified", "AdoptionVerified")
	}
	return t.commit(ctx, observer, before, candidate, receipt)
}

// preflightRefusal reports the state and reason that end the acquisition
// before any candidate is read, or an empty reason to continue.
func (t *acquisitionTx) preflightRefusal(before *acquisitionSnapshot, recovering bool) (string, string) {
	if before.receiptPresent() && !recovering || !before.unmarked() && !before.owned(t.current) {
		return "Conflict", "AdoptionOwnershipConflict"
	}
	if before.owned(t.current) && !before.receiptPresent() {
		return "Verified", "AlreadyOwned"
	}
	if (before.client != nil && !before.client.QualifiedLeaf()) || (before.role != nil && !before.role.QualifiedLeaf()) {
		if recovering {
			return "Partial", "AdoptionPartial"
		}
		return "Conflict", "AdoptionUnsupported"
	}
	return "", ""
}

// commit marks the provider object, then reads it back before deciding.
func (t *acquisitionTx) commit(ctx context.Context, observer *keycloak.Client, before *acquisitionSnapshot, candidate *api.AdoptionCandidateStatus, receipt string) (bool, ctrl.Result, error) {
	wBefore, reason := t.verifyWriter(ctx, before, candidate)
	if reason != "" {
		return t.result(ctx, candidate, "Conflict", reason)
	}
	last := readTargetCandidate(ctx, t.kube, t.reader, t.current, false)
	if reason := adoptionCandidateFailure(last, t.approval); reason != "" {
		return t.result(ctx, last, "Conflict", reason)
	}
	if t.guardFails(ctx) {
		return t.result(ctx, last, "Conflict", "AdoptionOwnershipConflict")
	}
	// A failed PUT may have committed. Always read back before deciding; never
	// retry the PUT inside this transaction and never roll back external state.
	_ = wBefore.mark(ctx, t.writer, t.current, receipt)
	after, err := readAcquisitionSnapshot(ctx, observer, t.current)
	if err != nil || !after.exactReceipt(t.current, receipt) || !before.same(after) || !acquisitionTargetUnchanged(ctx, t.reader, t.current) {
		return t.result(ctx, last, "Partial", "AdoptionPartial")
	}
	verified := readTargetCandidate(ctx, t.kube, t.reader, t.current, true)
	if adoptionCandidateFailure(verified, t.approval) != "" {
		return t.result(ctx, verified, "Partial", "AdoptionPartial")
	}
	return t.result(ctx, verified, "Verified", "AdoptionVerified")
}

// verifyWriter proves the writer talks to the reviewed provider and returns its
// pre-mutation snapshot, or the conflict reason.
func (t *acquisitionTx) verifyWriter(ctx context.Context, before *acquisitionSnapshot, candidate *api.AdoptionCandidateStatus) (*acquisitionSnapshot, string) {
	writerOrigin, originErr := adoptionEndpointOrigin(t.writer.BaseURL())
	if originErr != nil || writerOrigin != candidate.ProviderIdentity.Origin {
		return nil, "AdoptionIdentityChanged"
	}
	wRealm, err := t.writer.GetRealm(ctx, targetAdoptionRealm(t.current))
	if err != nil || wRealm.ID != candidate.ProviderIdentity.RealmID {
		return nil, "AdoptionIdentityChanged"
	}
	if t.guardFails(ctx) {
		return nil, "AdoptionOwnershipConflict"
	}
	wBefore, err := readAcquisitionSnapshot(ctx, t.writer, t.current)
	if err != nil || !before.same(wBefore) || !wBefore.unmarked() {
		return nil, "AdoptionObservationChanged"
	}
	// Re-read uncached metadata/spec/latch and the full reviewed candidate at
	// the mutation boundary. A label or annotation edit need not change generation.
	if !acquisitionTargetUnchanged(ctx, t.reader, t.current) {
		return nil, "AdoptionIdentityChanged"
	}
	return wBefore, ""
}

// Availability failures can invalidate output without changing the durable
// native receipt. Recover that output only after the Manage path has freshly
// verified exact ownership, preservation and the current target/authority guard.
// Applied evidence and credential checkpoints belong to their own controllers.
func recoverManagedAdoptionStatus(ctx context.Context, kube client.Client, o client.Object, s *acquisitionSnapshot) (bool, ctrl.Result, error) {
	values := s.attributes()[adoption.ReceiptKey]
	if len(values) != 1 {
		return true, ctrl.Result{}, errAdoptionIdentity
	}
	proof, err := adoption.ParseReceipt(values[0])
	if err != nil {
		return true, ctrl.Result{}, err
	}
	base, ok := o.DeepCopyObject().(client.Object)
	if !ok {
		return true, ctrl.Result{}, errAdoptionIdentity
	}
	var receipt **api.AdoptionReceiptStatus
	var conditions *[]metav1.Condition
	switch target := o.(type) {
	case *api.HankoApplication:
		receipt, conditions = &target.Status.AdoptionReceipt, &target.Status.Conditions
	case *api.HankoRole:
		receipt, conditions = &target.Status.AdoptionReceipt, &target.Status.Conditions
	case *api.HankoServiceAccount:
		receipt, conditions = &target.Status.AdoptionReceipt, &target.Status.Conditions
	default:
		return true, ctrl.Result{}, errAdoptionIdentity
	}
	want := &api.AdoptionReceiptStatus{ContractVersion: string(adoption.Version), CandidateHash: proof.CandidateHash, State: "Verified"}
	if reflect.DeepEqual(*receipt, want) {
		return false, ctrl.Result{}, nil
	}
	*receipt = want
	iamCondition(conditions, o.GetGeneration(), "OwnershipAdopted", metav1.ConditionTrue, "AdoptionVerified", "current native ownership and preservation proof recovered after an unavailable observation")
	err = kube.Status().Patch(ctx, o, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}))
	return true, ctrl.Result{RequeueAfter: requeueImmediately}, err
}

func adoptionCandidateFailure(c *api.AdoptionCandidateStatus, a adoption.Approval) string {
	if c == nil || !c.Complete || c.Truncated {
		return "AdoptionIncomplete"
	}
	for _, d := range c.Diff {
		if d.Code == "recreation-required" {
			return "AdoptionRequiresRecreation"
		}
		// Credential exclusion is intentional. Other opaque/native state is
		// not an acquisition exception to #47's reviewed semantic boundary.
		if d.Classification != string(adoption.SecurityExcluded) && d.RoundTrip != string(adoption.Lossless) && !qualifiedDefaultDiff(d) && !qualifiedNativeLocaleDiff(d) && !qualifiedNativeClientFlagDiff(d) {
			return "AdoptionUnsupported"
		}
	}
	if !c.Approvable {
		return "AdoptionUnsupported"
	}
	if c.CandidateHash != a.CandidateHash {
		return "AdoptionObservationChanged"
	}
	return ""
}

func qualifiedNativeLocaleDiff(d api.AdoptionDiffEntry) bool {
	return d.Field == "nativeLocale" && d.Code == string(adoption.NativeReadOnly) && d.Classification == string(adoption.Preserved) && d.RoundTrip == string(adoption.PreservedNative) && d.Current != nil && d.Desired == nil && len(d.Current.Set) == 0 && d.Current.Flag == nil && keycloak.QualifiedNativeLocale("locale", []string{d.Current.Text})
}

func qualifiedDefaultDiff(d api.AdoptionDiffEntry) bool {
	const prefix = "keycloakDefault."
	return strings.HasPrefix(d.Field, prefix) && d.Code == string(adoption.NativeReadOnly) && d.Classification == string(adoption.Preserved) && d.RoundTrip == string(adoption.PreservedNative) && d.Current != nil && d.Desired == nil && adoption.KeycloakDefault(strings.TrimPrefix(d.Field, prefix), d.Current.Text)
}

func targetAdoptionMode(o client.Object) string {
	switch t := o.(type) {
	case *api.HankoApplication:
		return effectiveMode(t)
	case *api.HankoRole:
		return effectiveRoleMode(t)
	case *api.HankoServiceAccount:
		return effectiveServiceAccountMode(t)
	case *api.HankoOrganization:
		return effectiveOrganizationMode(t)
	case *api.HankoResourceServer:
		if isImported(t.Labels) || t.Spec.Mode == ModeObserve {
			return ModeObserve
		}
		return ModeManage
	}
	return ""
}
func targetAdoptionRealm(o client.Object) string {
	switch t := o.(type) {
	case *api.HankoApplication:
		return t.Spec.RealmRef
	case *api.HankoRole:
		return t.Spec.RealmRef
	case *api.HankoServiceAccount:
		return t.Spec.RealmRef
	case *api.HankoOrganization:
		return t.Spec.RealmRef
	case *api.HankoResourceServer:
		return t.Spec.RealmRef
	}
	return ""
}
func adoptionTargetSpec(o client.Object) any {
	switch t := o.(type) {
	case *api.HankoApplication:
		return t.Spec
	case *api.HankoRole:
		return t.Spec
	case *api.HankoServiceAccount:
		return t.Spec
	case *api.HankoOrganization:
		return t.Spec
	case *api.HankoResourceServer:
		return t.Spec
	}
	return nil
}
func acquisitionTargetUnchanged(ctx context.Context, reader client.Reader, expected client.Object) bool {
	return acquisitionCurrentTarget(ctx, reader, expected, false)
}

func acquisitionCurrentTarget(ctx context.Context, reader client.Reader, expected client.Object, deleting bool) bool {
	current, ok := expected.DeepCopyObject().(client.Object)
	return ok && reader.Get(ctx, client.ObjectKeyFromObject(expected), current) == nil && current.GetUID() == expected.GetUID() && current.GetDeletionTimestamp().IsZero() != deleting && acquisitionMetadataEqual(current, expected)
}

func acquisitionMetadataEqual(current, expected client.Object) bool {
	return current.GetGeneration() == expected.GetGeneration() && current.GetDeletionTimestamp().Equal(expected.GetDeletionTimestamp()) && reflect.DeepEqual(current.GetAnnotations(), expected.GetAnnotations()) && reflect.DeepEqual(current.GetLabels(), expected.GetLabels()) && reflect.DeepEqual(adoptionTargetSpec(current), adoptionTargetSpec(expected))
}

func adoptionResult(ctx context.Context, kube client.Client, o client.Object, candidate *api.AdoptionCandidateStatus, a adoption.Approval, state, reason string) (bool, ctrl.Result, error) {
	base, ok := o.DeepCopyObject().(client.Object)
	if !ok {
		return true, ctrl.Result{}, errAdoptionIdentity
	}
	patch := client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})
	receipt := &api.AdoptionReceiptStatus{ContractVersion: string(adoption.Version), CandidateHash: a.CandidateHash, State: state}
	if _, err := (adoption.Receipt{ContractVersion: adoption.Version, TargetKind: adoptionTargetKind(o), TargetUID: string(o.GetUID()), CandidateHash: a.CandidateHash}).Canonical(); err != nil || reason == "AlreadyOwned" {
		receipt = nil
	}
	condition := metav1.ConditionFalse
	if state == "Verified" {
		condition = metav1.ConditionTrue
	}
	message := "ownership acquisition requires live reviewed identity and lossless observation; semantic Manage is a separate decision"
	switch t := o.(type) {
	case *api.HankoApplication:
		t.Status.AdoptionCandidate, t.Status.AdoptionReceipt = candidate, receipt
		t.Status.AppliedGeneration, t.Status.AppliedPlanHash = 0, ""
		iamCondition(&t.Status.Conditions, t.Generation, "OwnershipAdopted", condition, reason, message)
	case *api.HankoRole:
		t.Status.AdoptionCandidate, t.Status.AdoptionReceipt = candidate, receipt
		t.Status.AppliedGeneration, t.Status.AppliedPlanHash = 0, ""
		iamCondition(&t.Status.Conditions, t.Generation, "OwnershipAdopted", condition, reason, message)
	case *api.HankoServiceAccount:
		t.Status.AdoptionCandidate, t.Status.AdoptionReceipt = candidate, receipt
		// Retain historical rotation time across the read-only acquisition. Losing
		// it would make a later explicit Manage resume rotate a retained secret.
		t.Status.SecretRef, t.Status.NextRotation = nil, nil
		iamCondition(&t.Status.Conditions, t.Generation, "OwnershipAdopted", condition, reason, message)
	case *api.HankoOrganization:
		t.Status.AdoptionCandidate, t.Status.AdoptionReceipt = candidate, receipt
		iamCondition(&t.Status.Conditions, t.Generation, "OwnershipAdopted", condition, reason, message)
	case *api.HankoResourceServer:
		t.Status.AdoptionCandidate, t.Status.AdoptionReceipt = candidate, receipt
		t.Status.AppliedGeneration, t.Status.AppliedPlanHash = 0, ""
		iamCondition(&t.Status.Conditions, t.Generation, "OwnershipAdopted", condition, reason, message)
	}
	err := kube.Status().Patch(ctx, o, patch)
	return true, ctrl.Result{RequeueAfter: requeueWithJitter()}, err
}

type acquisitionSnapshot struct {
	client *keycloak.ClientOwnershipSnapshot
	role   *keycloak.RoleOwnershipSnapshot
}

func readAcquisitionSnapshot(ctx context.Context, kc *keycloak.Client, o client.Object) (*acquisitionSnapshot, error) {
	s := &acquisitionSnapshot{}
	var err error
	switch t := o.(type) {
	case *api.HankoApplication:
		s.client, err = kc.ReadClientOwnership(ctx, t.Spec.RealmRef, t.Spec.ClientID)
	case *api.HankoServiceAccount:
		s.client, err = kc.ReadClientOwnership(ctx, t.Spec.RealmRef, t.Spec.ClientID)
	case *api.HankoRole:
		s.role, err = kc.ReadRoleOwnership(ctx, t.Spec.RealmRef, t.Spec.Name)
	default:
		err = keycloak.ErrAdoptionPrecondition
	}
	return s, err
}
func (s *acquisitionSnapshot) attributes() map[string][]string {
	if s == nil {
		return nil
	}
	if s.role != nil {
		return s.role.Role.Attributes
	}
	r := map[string][]string{}
	if s.client != nil {
		for key, value := range s.client.Application.Attributes {
			r[key] = []string{value}
		}
	}
	return r
}
func (s *acquisitionSnapshot) receiptPresent() bool {
	_, present := s.attributes()[adoption.ReceiptKey]
	return present
}
func (s *acquisitionSnapshot) unmarked() bool {
	for key := range s.attributes() {
		if adoption.ReservedAttribute(key) {
			return false
		}
	}
	return true
}
func (s *acquisitionSnapshot) owned(o client.Object) bool {
	if _, application := o.(*api.HankoApplication); application && s.client != nil {
		return keycloak.ApplicationOwned(&s.client.Application, string(o.GetUID()))
	}
	attrs := s.attributes()
	allowed := map[string]bool{adoption.ReceiptKey: true}
	key := adoption.ApplicationOwnerKey
	if s.role != nil {
		key = adoption.RoleOwnerKey
	}
	if adoptionTargetKind(o) == "HankoServiceAccount" {
		allowed[adoption.ClientOwnerKindKey], allowed[adoption.ClientOwnerUIDKey] = true, true
		if !reflect.DeepEqual(attrs[adoption.ClientOwnerKindKey], []string{"HankoServiceAccount"}) || !reflect.DeepEqual(attrs[adoption.ClientOwnerUIDKey], []string{string(o.GetUID())}) {
			return false
		}
	} else {
		allowed[key] = true
		if !reflect.DeepEqual(attrs[key], []string{string(o.GetUID())}) || o.GetUID() == "" {
			return false
		}
	}
	for key := range attrs {
		if adoption.ReservedAttribute(key) && !allowed[key] {
			return false
		}
	}
	return true
}
func (s *acquisitionSnapshot) exactReceipt(o client.Object, expected string) bool {
	values := s.attributes()[adoption.ReceiptKey]
	return s.owned(o) && reflect.DeepEqual(values, []string{expected})
}
func (s *acquisitionSnapshot) same(other *acquisitionSnapshot) bool {
	if s == nil || other == nil {
		return false
	}
	if s.role != nil {
		return s.role.SameSemantics(other.role)
	}
	return s.client.SameSemantics(other.client)
}
func (s *acquisitionSnapshot) mark(ctx context.Context, kc *keycloak.Client, o client.Object, receipt string) error {
	uid, realm := string(o.GetUID()), targetAdoptionRealm(o)
	switch o.(type) {
	case *api.HankoApplication:
		return kc.MarkApplicationAdoption(ctx, realm, s.client, uid, receipt)
	case *api.HankoRole:
		return kc.MarkRoleAdoption(ctx, realm, s.role, uid, receipt)
	case *api.HankoServiceAccount:
		return kc.MarkServiceAccountAdoption(ctx, realm, s.client, uid, receipt)
	}
	return keycloak.ErrAdoptionPrecondition
}

func qualifiedNativeClientFlagDiff(d api.AdoptionDiffEntry) bool {
	return (d.Domain == "application" || d.Domain == "service-account") && (d.Field == "authorizationServices" || d.Field == "frontchannelLogout") && d.Code == string(adoption.NativeReadOnly) && d.Classification == string(adoption.Preserved) && d.RoundTrip == string(adoption.PreservedNative) && d.Current != nil && d.Current.Flag != nil && len(d.Current.Set) == 0 && d.Current.Text == "" && d.Desired == nil
}
