package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"time"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/fleetplan"
	"github.com/Alien6-Studio/hankoshell-operator/internal/hub"
	"github.com/Alien6-Studio/hankoshell-operator/internal/observability"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strictjson "sigs.k8s.io/json"
)

var errFleetCheckpointWrite = errors.New("fleet checkpoint write not acknowledged")

func fleetStatusPatch(tenant *api.HankoTenant) client.Patch {
	return client.MergeFromWithOptions(tenant.DeepCopy(), client.MergeFromWithOptimisticLock{})
}

func fleetCheckpoint(tenant *api.HankoTenant) (fleetplan.Checkpoint, error) {
	if tenant.Status.FleetPlan == nil {
		return fleetplan.Checkpoint{}, nil
	}
	s := tenant.Status.FleetPlan
	if s.TenantUID != string(tenant.UID) {
		return fleetplan.Checkpoint{}, fleetplan.Refusal("FleetCheckpointInvalid")
	}
	return fleetplan.Checkpoint{Sequence: s.Sequence, Identity: s.Identity, Applied: s.AppliedIdentity == s.Identity}, nil
}

// applyFleetPlan never uses legacy HMAC after signed mode was locally enabled or
// checkpointed. Content is validated in full before persisting acceptance.
func (r *HankoTenantReconciler) applyFleetPlan(ctx context.Context, tenant *api.HankoTenant, hubClient *hub.Client, tenantID, clusterID string) (string, map[string]int, string, error) {
	target, trust, err := r.fleetTargetAndTrust(ctx, tenant, tenantID, clusterID)
	if err != nil {
		return "", nil, "", err
	}
	run, err := r.verifyFleetPlan(ctx, tenant, hubClient, target, trust)
	if err != nil {
		return "", nil, "", err
	}
	verified := run.verified
	plan := verified.Plan()
	content := plan.Content
	bundle := &hub.Bundle{Version: strconv.FormatInt(plan.Sequence, 10), TenantID: tenantID, IAMProfiles: content.IAMProfiles, Realms: content.Realms, Apps: content.Apps, Themes: content.Themes, ServiceAccounts: content.ServiceAccounts}
	if err := r.preflightFleetContent(ctx, tenant, bundle); err != nil {
		return "", nil, "", err
	}
	rollout, permissionExpiry, evaluationErr := r.evaluateFleetRollout(ctx, tenant, verified, []byte(trust.Data[fleetRolloutKey]))
	decision := fleetRolloutStatus(tenant, verified, rollout)
	original := tenant.DeepCopy()
	guard := func() error {
		if err := fleetPermissionFresh(permissionExpiry); err != nil {
			return err
		}
		return r.fleetAuthorityCurrent(ctx, original, trust, run.envelope, target, verified.Identity())
	}
	if err := guard(); err != nil {
		return "", nil, "", err
	}
	if evaluationErr != nil {
		return "", nil, "", r.refuseFleetEvaluation(ctx, tenant, decision, rollout, evaluationErr)
	}
	cacheRef, err := r.retainFleetPlan(ctx, tenant, verified, run.envelope, []byte(trust.Data[fleetTrustKey]))
	if err != nil {
		return "", nil, "", err
	}
	if err := guard(); err != nil {
		return "", nil, "", err
	}
	selected := rollout.Content()
	bundle = &hub.Bundle{Version: bundle.Version, TenantID: tenantID, IAMProfiles: selected.IAMProfiles, Realms: selected.Realms, Apps: selected.Apps, Themes: selected.Themes, ServiceAccounts: selected.ServiceAccounts}
	delivered := fleetDelivered(tenant, run.checkpoint, verified, decision)
	if !delivered || tenant.Status.FleetPlan.Cache == nil {
		delivery := fleetDelivery{verified: verified, checkpoint: run.checkpoint, cacheRef: cacheRef, rollbackRef: run.rollbackRef, decision: decision, rollout: rollout, bundle: bundle, guard: guard, original: &original}
		if err := r.deliverFleetBundle(ctx, tenant, delivery); err != nil {
			return "", nil, "", err
		}
	}
	reason, err := r.finalizeFleetPlan(ctx, tenant, verified, decision, rollout, delivered, run.disconnected, guard)
	if err != nil {
		return "", nil, "", err
	}
	return bundle.Version, fleetContentCounts(selected), reason, nil
}

// fleetTargetAndTrust resolves the scope of the tenant and loads the local
// trust configuration, applying the local rollout override.
func (r *HankoTenantReconciler) fleetTargetAndTrust(ctx context.Context, tenant *api.HankoTenant, tenantID, clusterID string) (fleetplan.Target, *corev1.ConfigMap, error) {
	if r.FleetTrustConfigMapName == "" {
		return fleetplan.Target{}, nil, fleetplan.Refusal("FleetLegacyDowngrade")
	}
	if clusterID == "" || tenant.UID == "" {
		return fleetplan.Target{}, nil, fleetplan.Refusal("FleetTargetMismatch")
	}
	target := fleetplan.Target{Scope: fleetplan.Scope{TenantID: tenantID, ClusterID: clusterID, Namespace: tenant.Namespace, TenantName: tenant.Name}, TenantUID: string(tenant.UID)}
	trust := &corev1.ConfigMap{}
	trustKey := client.ObjectKey{Namespace: tenant.Namespace, Name: r.FleetTrustConfigMapName}
	if err := r.tenantReader().Get(ctx, trustKey, trust); err != nil {
		return fleetplan.Target{}, nil, fleetplan.Refusal("FleetTrustUnavailable")
	}
	if trust.UID == "" || trust.ResourceVersion == "" || !trust.DeletionTimestamp.IsZero() || len(trust.Data[fleetTrustKey]) > fleetplan.MaxTrust {
		return fleetplan.Target{}, nil, fleetplan.Refusal("FleetTrustInvalid")
	}
	if err := fleetplan.LocalOverride([]byte(trust.Data[fleetRolloutKey]), target); err != nil {
		return fleetplan.Target{}, nil, err
	}
	return target, trust, nil
}

// fleetVerification carries the verified plan and the inputs it was verified
// from.
type fleetVerification struct {
	envelope     []byte
	checkpoint   fleetplan.Checkpoint
	verified     fleetplan.Verified
	disconnected bool
	rollbackRef  *api.FleetPlanReference
}

// verifyFleetPlan verifies the signed plan against the local trust and the
// checkpoint, then checks the cache, the recovery time and the rollback
// reference.
func (r *HankoTenantReconciler) verifyFleetPlan(ctx context.Context, tenant *api.HankoTenant, hubClient *hub.Client, target fleetplan.Target, trust *corev1.ConfigMap) (*fleetVerification, error) {
	envelope, disconnected, err := r.fleetEnvelope(ctx, tenant, hubClient)
	if err != nil {
		return nil, err
	}
	checkpoint, err := fleetCheckpoint(tenant)
	if err != nil {
		return nil, err
	}
	verified, err := fleetplan.Verify(envelope, []byte(trust.Data[fleetTrustKey]), target, time.Now(), checkpoint)
	observability.Default.Verification("fleet", err)
	if err != nil {
		return nil, err
	}
	if disconnected && (tenant.Status.FleetPlan.Cache.Identity != verified.Identity() || tenant.Status.FleetPlan.Identity != verified.Identity() || tenant.Status.FleetPlan.Cache.Sequence != verified.Plan().Sequence) {
		return nil, fleetplan.Refusal("FleetCacheInvalid")
	}
	if err := fleetRecoveryTime(tenant, verified.Identity()); err != nil {
		return nil, err
	}
	rollbackRef, err := r.fleetRollbackReference(ctx, tenant, verified, []byte(trust.Data[fleetTrustKey]))
	if err != nil {
		return nil, err
	}
	return &fleetVerification{envelope: envelope, checkpoint: checkpoint, verified: verified, disconnected: disconnected, rollbackRef: rollbackRef}, nil
}

// fleetPermissionFresh refuses once the permission evidence has expired.
func fleetPermissionFresh(expiry time.Time) error {
	if !expiry.IsZero() && !time.Now().Before(expiry) {
		return fleetplan.Refusal("FleetPermissionEvidenceExpired")
	}
	return nil
}

// refuseFleetEvaluation records a refused rollout decision and returns the
// evaluation error, or the error of the status write when it fails.
func (r *HankoTenantReconciler) refuseFleetEvaluation(ctx context.Context, tenant *api.HankoTenant, decision *api.FleetRolloutStatus, rollout fleetplan.Rollout, evaluationErr error) error {
	decision.State = "Refused"
	if rollout.Selected == nil {
		decision.Refused = boundedFleetCount(len(rollout.Objects))
		decision.Pending = 0
	}
	if err := r.persistFleetDecision(ctx, tenant, decision); err != nil {
		return err
	}
	return evaluationErr
}

// fleetDelivered reports whether the selected content of the verified plan was
// already delivered.
func fleetDelivered(tenant *api.HankoTenant, checkpoint fleetplan.Checkpoint, verified fleetplan.Verified, decision *api.FleetRolloutStatus) bool {
	if verified.Current() {
		return true
	}
	previous := tenant.Status.FleetRollout
	if checkpoint.Sequence != verified.Plan().Sequence || checkpoint.Identity != verified.Identity() || previous == nil {
		return false
	}
	return previous.Identity == decision.Identity && previous.SelectionHash == decision.SelectionHash && previous.Pending == 0 && (previous.State == "Applied" || previous.State == "Partial")
}

// fleetDelivery carries what the checkpoint and the delivery of a bundle need.
type fleetDelivery struct {
	verified    fleetplan.Verified
	checkpoint  fleetplan.Checkpoint
	cacheRef    *api.FleetPlanReference
	rollbackRef *api.FleetPlanReference
	decision    *api.FleetRolloutStatus
	rollout     fleetplan.Rollout
	bundle      *hub.Bundle
	guard       func() error
	// original is the tenant snapshot the guard compares against. The guard
	// reads it while the bundle applies, so delivery refreshes it in place.
	original **api.HankoTenant
}

// deliverFleetBundle persists the checkpoint of the plan, then applies the
// bundle. It refreshes the guarded tenant snapshot before the first write.
func (r *HankoTenantReconciler) deliverFleetBundle(ctx context.Context, tenant *api.HankoTenant, d fleetDelivery) error {
	patch := fleetStatusPatch(tenant)
	plan := d.verified.Plan()
	if d.checkpoint.Sequence != plan.Sequence || d.checkpoint.Identity != d.verified.Identity() {
		tenant.Status.FleetPlan = nextFleetPlanStatus(tenant, plan, d.verified.Identity(), d.cacheRef, d.rollbackRef)
	}
	tenant.Status.FleetPlan.Cache = d.cacheRef
	tenant.Status.FleetPlan.HubEndpointHash = fleetplan.EndpointIdentity(tenant.Spec.HubEndpoint)
	verifiedAt := metav1.Now()
	tenant.Status.FleetPlan.VerifiedAt = &verifiedAt
	tenant.Status.FleetRollout = d.decision
	if err := r.Status().Patch(ctx, tenant, patch); err != nil {
		return fmt.Errorf("%w: %w", errFleetCheckpointWrite, err)
	}
	*d.original = tenant.DeepCopy()
	if counts, err := r.applyBundleGuarded(ctx, tenant, d.bundle, d.guard); err != nil {
		return r.fleetBundleFailure(ctx, tenant, d.decision, d.rollout, counts, err)
	}
	return nil
}

// nextFleetPlanStatus builds the status of a newly accepted plan from the
// previous one and appends the transition to the bounded journal.
func nextFleetPlanStatus(tenant *api.HankoTenant, plan fleetplan.Plan, identity string, cacheRef, rollbackRef *api.FleetPlanReference) *api.FleetPlanStatus {
	previous, applied := "", ""
	var previousCache *api.FleetPlanReference
	var journal []api.FleetPlanTransition
	if current := tenant.Status.FleetPlan; current != nil {
		previous = current.Identity
		applied = current.AppliedIdentity
		previousCache = current.Cache.DeepCopy()
		journal = append(journal, current.Journal...)
	}
	journal = append(journal, api.FleetPlanTransition{Sequence: plan.Sequence, Identity: identity, RollbackOf: plan.RollbackOf, AcceptedAt: cacheRef.AcceptedAt})
	if len(journal) > 16 {
		journal = journal[len(journal)-16:]
	}
	return &api.FleetPlanStatus{Sequence: plan.Sequence, Identity: identity, PreviousIdentity: previous, AppliedIdentity: applied, KeyID: plan.KeyID, TenantUID: string(tenant.UID), ExpiresAt: metav1.NewTime(plan.ExpiresAt), Cache: cacheRef, PreviousCache: previousCache, RollbackReference: rollbackRef, Journal: journal}
}

// fleetBundleFailure records the partial progress of a failed bundle apply and
// returns the refusal to report.
func (r *HankoTenantReconciler) fleetBundleFailure(ctx context.Context, tenant *api.HankoTenant, decision *api.FleetRolloutStatus, rollout fleetplan.Rollout, counts map[string]int, err error) error {
	if fleetplan.Reason(err) != "FleetAuthorityChanged" {
		acknowledged := 0
		for _, count := range counts {
			acknowledged += count
		}
		decision.Applied = boundedFleetCount(acknowledged)
		decision.Pending = boundedFleetCount(len(rollout.Objects) - rollout.Refused - acknowledged)
		if statusErr := r.persistFleetDecision(ctx, tenant, decision); statusErr != nil {
			return statusErr
		}
	}
	var refusal fleetplan.Refusal
	if errors.As(err, &refusal) {
		return refusal
	}
	return fleetplan.Refusal(bundleApplyReason(err))
}

// finalizeFleetPlan persists the final rollout decision and returns the
// reason to report.
func (r *HankoTenantReconciler) finalizeFleetPlan(ctx context.Context, tenant *api.HankoTenant, verified fleetplan.Verified, decision *api.FleetRolloutStatus, rollout fleetplan.Rollout, delivered, disconnected bool, guard func() error) (string, error) {
	if err := guard(); err != nil {
		return "", err
	}
	patch := fleetStatusPatch(tenant)
	decision.Applied, decision.Pending = boundedFleetCount(len(rollout.Objects)-rollout.Refused), 0
	decision.State = "Applied"
	reason := "FleetPlanApplied"
	if delivered {
		reason = "FleetPlanCurrent"
	}
	if decision.Refused > 0 {
		decision.State, reason = "Partial", "FleetPlanPartial"
	} else {
		tenant.Status.FleetPlan.AppliedIdentity = verified.Identity()
	}
	verifiedAt := metav1.Now()
	tenant.Status.FleetPlan.VerifiedAt = &verifiedAt
	tenant.Status.FleetPlan.HubEndpointHash = fleetplan.EndpointIdentity(tenant.Spec.HubEndpoint)
	tenant.Status.FleetRollout = decision
	if err := r.Status().Patch(ctx, tenant, patch); err != nil {
		return "", fmt.Errorf("%w: %w", errFleetCheckpointWrite, err)
	}
	if disconnected {
		reason = "FleetPlanDisconnected"
	}
	r.pruneFleetCaches(ctx, tenant)
	return reason, nil
}

func fleetContentCounts(content fleetplan.Content) map[string]int {
	return map[string]int{"iamProfiles": len(content.IAMProfiles), "realms": len(content.Realms), "apps": len(content.Apps), "themes": len(content.Themes), "serviceAccounts": len(content.ServiceAccounts)}
}

func (r *HankoTenantReconciler) fleetAuthorityCurrent(ctx context.Context, expected *api.HankoTenant, trust *corev1.ConfigMap, envelope []byte, target fleetplan.Target, identity string) error {
	live := &api.HankoTenant{}
	if err := r.tenantReader().Get(ctx, client.ObjectKeyFromObject(expected), live); err != nil {
		return fleetplan.Refusal("FleetAuthorityChanged")
	}
	if live.UID != expected.UID || live.Generation != expected.Generation || !live.DeletionTimestamp.IsZero() ||
		!reflect.DeepEqual(live.Spec, expected.Spec) || !reflect.DeepEqual(live.Status.FleetPlan, expected.Status.FleetPlan) {
		return fleetplan.Refusal("FleetAuthorityChanged")
	}
	if err := fleetRecoveryTime(live, identity); err != nil {
		return err
	}
	current := &corev1.ConfigMap{}
	if err := r.tenantReader().Get(ctx, client.ObjectKeyFromObject(trust), current); err != nil || current.UID != trust.UID || !current.DeletionTimestamp.IsZero() {
		return fleetplan.Refusal("FleetTrustChanged")
	}
	if err := fleetplan.LocalOverride([]byte(current.Data[fleetRolloutKey]), target); err != nil {
		return err
	}
	if current.ResourceVersion != trust.ResourceVersion {
		return fleetplan.Refusal("FleetTrustChanged")
	}
	checkpoint, err := fleetCheckpoint(live)
	if err != nil {
		return err
	}
	verified, err := fleetplan.Verify(envelope, []byte(current.Data[fleetTrustKey]), target, time.Now(), checkpoint)
	observability.Default.Verification("fleet", err)
	if err != nil {
		return err
	}
	if verified.Identity() != identity {
		return fleetplan.Refusal("FleetAuthorityChanged")
	}
	return nil
}

func (r *HankoTenantReconciler) preflightFleetContent(ctx context.Context, tenant *api.HankoTenant, bundle *hub.Bundle) error {
	objects, err := r.prepareBundle(ctx, tenant, bundle)
	if err != nil {
		return fleetplan.Refusal(bundleApplyReason(err))
	}
	for _, item := range objects {
		typed, err := r.Client.Scheme().New(item.desired.GroupVersionKind())
		if err != nil {
			return fleetplan.Refusal("FleetContentInvalid")
		}
		raw, err := json.Marshal(item.desired.Object)
		if err != nil {
			return fleetplan.Refusal("FleetContentInvalid")
		}
		failures, err := strictjson.UnmarshalStrict(raw, typed)
		if err != nil || len(failures) != 0 {
			return fleetplan.Refusal("FleetContentInvalid")
		}
		candidate := item.desired.DeepCopy()
		if !item.exists {
			err = r.Create(ctx, candidate, client.DryRunAll, client.FieldValidation("Strict"))
		} else {
			candidate = item.current.DeepCopy()
			candidate.Object["spec"] = item.desired.Object["spec"]
			err = r.Update(ctx, candidate, client.DryRunAll, client.FieldValidation("Strict"))
		}
		if err != nil {
			return fleetplan.Refusal("FleetContentInvalid")
		}
	}
	return nil
}

func fleetEvidence(tenant *api.HankoTenant) *hub.FleetPlanEvidence {
	if s := tenant.Status.FleetPlan; s != nil {
		return &hub.FleetPlanEvidence{Sequence: s.Sequence, Identity: s.Identity, AppliedIdentity: s.AppliedIdentity}
	}
	return nil
}
