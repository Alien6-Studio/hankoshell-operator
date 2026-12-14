package controller

import (
	"context"
	"errors"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hankoshv1alpha1 "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/fleetplan"
	"github.com/Alien6-Studio/hankoshell-operator/internal/hub"
	"github.com/Alien6-Studio/hankoshell-operator/internal/version"
)

// tenantSync carries the state of one HankoTenant reconciliation across its
// ordered steps. Each step either continues or ends the reconciliation with
// the result it returns.
type tenantSync struct {
	tenant            *hankoshv1alpha1.HankoTenant
	patch             client.Patch
	now               metav1.Time
	signed            bool
	credentials       storedHubCredentials
	tenantID          string
	hubClient         *hub.Client
	bundleVersion     string
	counts            map[string]int
	appliedReason     string
	meshRegistrations []hub.MeshRegistration
}

type tenantSyncStep func(context.Context, *tenantSync) (bool, ctrl.Result, error)

func stopTenantSync(result ctrl.Result, err error) (bool, ctrl.Result, error) {
	return true, result, err
}

func continueTenantSync() (bool, ctrl.Result, error) {
	return false, ctrl.Result{}, nil
}

func (s *tenantSync) fleetPlanAccepted() bool {
	return s.signed && s.tenant.Status.FleetPlan != nil
}

func (s *tenantSync) partial() bool {
	return s.appliedReason == "FleetPlanPartial"
}

func (r *HankoTenantReconciler) loadTenant(ctx context.Context, req ctrl.Request, tenant *hankoshv1alpha1.HankoTenant) (bool, ctrl.Result, error) {
	if err := r.tenantReader().Get(ctx, req.NamespacedName, tenant); err != nil {
		if apierrors.IsNotFound(err) {
			r.Pool.Remove(req.Namespace + "/" + req.Name)
		}
		return true, ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !tenant.DeletionTimestamp.IsZero() {
		r.Pool.Remove(tenant.Namespace + "/" + tenant.Name)
		r.clearDegraded(tenant)
		return true, ctrl.Result{}, nil
	}
	return continueTenantSync()
}

func (r *HankoTenantReconciler) admitTenantRouting(ctx context.Context, s *tenantSync) (bool, ctrl.Result, error) {
	tenant := s.tenant
	if r.HubTransportPolicy != nil {
		if err := r.HubTransportPolicy.Validate(tenant.Spec.HubEndpoint, tenant.Spec.HubTransport,
			tenant.Spec.HubEnrollmentEndpoint, tenant.Spec.HubEnrollSecretRef != nil); err != nil {
			r.Pool.Remove(tenant.Namespace + "/" + tenant.Name)
			return stopTenantSync(r.setError(ctx, nil, tenant, s.patch, "EnterpriseTransportRequired", err))
		}
	}

	// Register provider routing before enrollment, credential rotation or any Hub
	// request. Hub availability must never decide which Keycloak owns a tenant.
	if reason, err := r.registerTenantKeycloak(ctx, tenant); err != nil {
		return stopTenantSync(r.setError(ctx, nil, tenant, s.patch, reason, err))
	}

	s.signed = r.fleetEnabled(tenant)
	if s.signed {
		if err := r.fleetHubAuthority(ctx, tenant); err != nil {
			r.Pool.Remove(tenant.Namespace + "/" + tenant.Name)
			return stopTenantSync(r.setError(ctx, nil, tenant, s.patch, fleetplan.Reason(err), err))
		}
	}
	return continueTenantSync()
}

// acquireTenantCredentials reads the Hub credential and self-enrolls only
// when its Secret is absent.
func (r *HankoTenantReconciler) acquireTenantCredentials(ctx context.Context, s *tenantSync) (bool, ctrl.Result, error) {
	tenant := s.tenant
	credentials, err := r.readHubCredentials(ctx, tenant.Namespace, tenant.Spec.HubTokenSecretRef.Name)
	if apierrors.IsNotFound(err) {
		return r.enrollTenant(ctx, s, err)
	}
	if err != nil {
		return stopTenantSync(r.setError(ctx, nil, tenant, s.patch, "HubCredentialsInvalid", err))
	}
	s.credentials = credentials
	return continueTenantSync()
}

func (r *HankoTenantReconciler) enrollTenant(ctx context.Context, s *tenantSync, missing error) (bool, ctrl.Result, error) {
	tenant := s.tenant
	if s.fleetPlanAccepted() {
		return stopTenantSync(r.reconcileFleetDisconnected(ctx, tenant))
	}
	if tenant.Status.ClusterID != "" {
		return stopTenantSync(r.setError(ctx, nil, tenant, s.patch, "HubIdentityRecoveryRequired",
			fmt.Errorf("hub credential Secret %q is missing for registered cluster %q; recover credentials for this identity instead of enrolling again", tenant.Spec.HubTokenSecretRef.Name, tenant.Status.ClusterID)))
	}
	if tenant.Spec.HubEnrollSecretRef == nil {
		return stopTenantSync(r.setError(ctx, nil, tenant, s.patch, "HubTokenMissing", missing))
	}
	credentials, err := r.enrollWithHub(ctx, tenant)
	if err != nil {
		// A successful exchange owns a Hub identity even if local validation
		// or Secret persistence fails. Remember it rather than spending a new token.
		if credentials.ClusterID != "" {
			tenant.Status.ClusterID = credentials.ClusterID
			tenant.Status.TenantID = credentials.TenantID
		}
		return stopTenantSync(r.setError(ctx, nil, tenant, s.patch, "HubEnrollFailed", err))
	}
	s.credentials = credentials
	return continueTenantSync()
}

func (r *HankoTenantReconciler) bindTenantIdentity(ctx context.Context, s *tenantSync) (bool, ctrl.Result, error) {
	if reason, err := s.resolveIdentity(r.HubTransportPolicy != nil); err != nil {
		return stopTenantSync(r.setError(ctx, nil, s.tenant, s.patch, reason, err))
	}

	// Persist enrollment identity before synchronization can fail. Losing the
	// credential Secret after a failed first bundle must not create a new ID.
	tenant := s.tenant
	if s.credentials.ClusterID != "" && (tenant.Status.ClusterID == "" || tenant.Status.TenantID == "") {
		tenant.Status.TenantID = s.tenantID
		tenant.Status.ClusterID = s.credentials.ClusterID
		if err := r.Status().Patch(ctx, tenant, s.patch); err != nil {
			return true, ctrl.Result{}, fmt.Errorf("persist enrolled tenant identity: %w", err)
		}
		s.patch = client.MergeFrom(tenant.DeepCopy())
	}
	return continueTenantSync()
}

// resolveIdentity sets the tenant ID, either declared in the spec or learned
// at enrollment and persisted next to the short-lived token, and returns the
// refusal reason when the credential does not match the registered identity.
func (s *tenantSync) resolveIdentity(enterprise bool) (string, error) {
	tenant, credentials := s.tenant, s.credentials
	if enterprise && !s.enterpriseCredentialsValid() {
		return "EnterpriseCredentialInvalid",
			fmt.Errorf("enterprise Hub credentials require an identified tenant and cluster and a future expiration")
	}
	s.tenantID = tenant.Spec.HubTenantID
	if s.tenantID == "" {
		s.tenantID = credentials.TenantID
	}
	if s.tenantID == "" {
		return "HubTenantIDUnknown", fmt.Errorf("hub tenant ID is absent from both spec and credential Secret")
	}
	if credentials.TenantID != "" && s.tenantID != credentials.TenantID {
		return "HubTenantIDMismatch",
			fmt.Errorf("hub credential belongs to tenant %q, spec declares %q", credentials.TenantID, s.tenantID)
	}
	if (tenant.Status.ClusterID != "" && tenant.Status.ClusterID != credentials.ClusterID) ||
		(tenant.Status.TenantID != "" && tenant.Status.TenantID != s.tenantID) {
		return "HubIdentityMismatch",
			fmt.Errorf("hub credential Secret does not match the registered tenant/cluster identity; recover credentials for the existing identity")
	}
	return "", nil
}

func (s *tenantSync) enterpriseCredentialsValid() bool {
	credentials := s.credentials
	if credentials.ClusterID == "" || credentials.TenantID == "" || credentials.ExpiresAt.IsZero() {
		return false
	}
	return credentials.ExpiresAt.After(s.now.Time) || s.fleetPlanAccepted()
}

func (r *HankoTenantReconciler) refreshTenantCredential(ctx context.Context, s *tenantSync) (bool, ctrl.Result, error) {
	tenant := s.tenant
	if s.signed {
		if err := r.fleetHubAuthority(ctx, tenant); err != nil {
			return stopTenantSync(r.setError(ctx, nil, tenant, s.patch, fleetplan.Reason(err), err))
		}
	}
	if s.fleetPlanAccepted() && !s.credentials.ExpiresAt.IsZero() && !s.credentials.ExpiresAt.After(s.now.Time) {
		return stopTenantSync(r.reconcileFleetDisconnected(ctx, tenant))
	}
	credentials, err := r.ensureHubCredential(ctx, tenant, s.credentials, s.tenantID)
	if err != nil {
		if s.fleetPlanAccepted() {
			return stopTenantSync(r.reconcileFleetDisconnected(ctx, tenant))
		}
		return stopTenantSync(r.setError(ctx, nil, tenant, s.patch, "HubCredentialRotationFailed", err))
	}
	s.credentials = credentials
	// Legacy credentials may only acquire their bounded ID during rotation.
	// Preserve it even if a later bundle or mesh policy request fails.
	tenant.Status.TenantID = s.tenantID
	tenant.Status.ClusterID = credentials.ClusterID
	s.hubClient = r.tenantHubClient(tenant, s.tenantID, credentials.Token)
	return continueTenantSync()
}

func (r *HankoTenantReconciler) syncTenantBundle(ctx context.Context, s *tenantSync) (bool, ctrl.Result, error) {
	s.appliedReason = "BundleApplied"
	apply := r.applyHubBundle
	if s.signed {
		apply = r.applySignedFleetPlan
	}
	if done, result, err := apply(ctx, s); done {
		return done, result, err
	}
	meshRegistrations, err := r.collectMeshRegistrations(ctx, s.tenant, s.tenantID, s.credentials.ClusterID)
	if err != nil {
		return stopTenantSync(r.setError(ctx, s.hubClient, s.tenant, s.patch, "MeshRegistrationInvalid", err))
	}
	s.counts["meshServices"] = len(meshRegistrations)
	s.meshRegistrations = meshRegistrations
	return continueTenantSync()
}

func (r *HankoTenantReconciler) applySignedFleetPlan(ctx context.Context, s *tenantSync) (bool, ctrl.Result, error) {
	tenant := s.tenant
	bundleVersion, counts, appliedReason, err := r.applyFleetPlan(ctx, tenant, s.hubClient, s.tenantID, s.credentials.ClusterID)
	if errors.Is(err, errFleetCheckpointWrite) {
		return true, ctrl.Result{}, err
	}
	s.bundleVersion, s.counts, s.appliedReason = bundleVersion, counts, appliedReason
	s.patch = fleetStatusPatch(tenant)
	if err != nil {
		reason := fleetplan.Reason(err)
		// A changed local tenant belongs to a fresh reconcile. Do not publish
		// an obsolete error condition over its new intent or checkpoint.
		if reason == "FleetAuthorityChanged" {
			return true, ctrl.Result{}, err
		}
		if reason == "FleetPlanExpired" && fleetAcceptedExpired(tenant) {
			tenant.Status.FleetPlan.Expired = true
		}
		fleetRolloutRefusal(tenant, reason)
		return stopTenantSync(r.setError(ctx, s.hubClient, tenant, s.patch, reason, err))
	}
	if appliedReason == "FleetPlanDisconnected" {
		return stopTenantSync(r.fleetDisconnectedStatus(ctx, tenant, nil))
	}
	return continueTenantSync()
}

func (r *HankoTenantReconciler) applyHubBundle(ctx context.Context, s *tenantSync) (bool, ctrl.Result, error) {
	tenant := s.tenant
	sb, err := s.hubClient.FetchBundle(ctx)
	if err != nil {
		return stopTenantSync(r.setError(ctx, s.hubClient, tenant, s.patch, "BundleFetchFailed", err))
	}
	if !s.hubClient.VerifyBundle(sb) {
		return stopTenantSync(r.setError(ctx, s.hubClient, tenant, s.patch, "BundleSignatureInvalid",
			fmt.Errorf("HMAC-SHA256 signature mismatch for bundle version %q", sb.Bundle.Version)))
	}
	counts, err := r.applyBundle(ctx, tenant, &sb.Bundle)
	if err != nil {
		return stopTenantSync(r.setError(ctx, s.hubClient, tenant, s.patch, bundleApplyReason(err), err))
	}
	s.counts, s.bundleVersion = counts, sb.Bundle.Version
	return continueTenantSync()
}

func (r *HankoTenantReconciler) reportTenantStatus(ctx context.Context, s *tenantSync) (bool, ctrl.Result, error) {
	ack, reportErr := r.reportConvergedStatus(ctx, s.hubClient, s.tenant, r.tenantOperatorStatus(ctx, s))
	if reportErr != nil && s.signed {
		reportErr = fleetplan.Refusal("FleetHubStatusUnavailable")
	}
	if reportErr != nil {
		if r.MeshPolicyConfigMapName != "" {
			return stopTenantSync(r.setError(ctx, s.hubClient, s.tenant, s.patch, "MeshPolicyStatusReportFailed", reportErr))
		}
		log.FromContext(ctx).Error(reportErr, "report status to hub (non-fatal)")
		return continueTenantSync()
	}
	return r.followHubAcknowledgement(ctx, s, ack)
}

func (r *HankoTenantReconciler) tenantOperatorStatus(ctx context.Context, s *tenantSync) hub.OperatorStatus {
	tenant := s.tenant
	phase, health, detail := "Synced", "healthy", ""
	if reason, blocked := r.degradedReason(tenant); blocked {
		// A command or projection failed on a previous cycle. Report one
		// stable degraded state so the fleet view does not flap between
		// Synced and Error on every reconcile while the condition persists;
		// it is cleared only when a reconcile fully completes.
		phase, health, detail = "Error", "degraded", reason
	}
	reportedBundleVersion := s.bundleVersion
	if s.partial() {
		phase, health, detail = "Error", "degraded", "FleetPlanPartial"
		reportedBundleVersion = tenant.Status.BundleVersion
	}
	status := hub.OperatorStatus{
		TenantID:          s.tenantID,
		BundleVersion:     reportedBundleVersion,
		Phase:             phase,
		ResourceCount:     s.counts,
		AgentVersion:      version.Agent,
		Transport:         hubTransport(tenant.Spec.HubTransport),
		Health:            health,
		Detail:            detail,
		MeshRegistrations: &s.meshRegistrations,
		FleetPlan:         fleetEvidence(tenant),
		FleetRollout:      fleetRolloutEvidence(tenant),
	}
	if r.Supervision != nil {
		// Collected only on the success path: the error path stays cheap and
		// the Hub keeps the last summary with its own received timestamp.
		status.Supervision = r.Supervision.Collect(ctx)
	}
	return status
}

func (r *HankoTenantReconciler) followHubAcknowledgement(ctx context.Context, s *tenantSync, ack *hub.StatusAck) (bool, ctrl.Result, error) {
	switch {
	case ack != nil && ack.Decommission != nil:
		// Hub asked this operator to uninstall itself. Nothing else is worth
		// reconciling: run the ordered removal instead of finishing the sync.
		return stopTenantSync(r.executeDecommission(ctx, s.tenant, s.patch, s.hubClient, ack.Decommission))
	case ack != nil && ack.AgentUpdate != nil:
		// Hub asked this operator to converge on the reference agent release.
		// The current sync already completed; restart on the pinned image.
		return stopTenantSync(r.executeAgentUpdate(ctx, s.tenant, s.patch, s.hubClient, ack.AgentUpdate))
	case r.MeshPolicyConfigMapName != "":
		envelope, err := s.hubClient.FetchMeshPolicy(ctx)
		if err != nil {
			return stopTenantSync(r.setError(ctx, s.hubClient, s.tenant, s.patch, "MeshPolicyFetchFailed", err))
		}
		if err := r.projectMeshPolicy(ctx, s.tenant, s.tenantID, s.credentials.ClusterID, envelope); err != nil {
			return stopTenantSync(r.setError(ctx, s.hubClient, s.tenant, s.patch, "MeshPolicyProjectionFailed", err))
		}
	}
	return continueTenantSync()
}

func (r *HankoTenantReconciler) completeTenantSync(ctx context.Context, s *tenantSync) (ctrl.Result, error) {
	markTenantSynced(s)
	if err := r.Status().Patch(ctx, s.tenant, s.patch); err != nil {
		return ctrl.Result{}, fmt.Errorf("patch tenant status: %w", err)
	}
	r.clearDegraded(s.tenant)

	log.FromContext(ctx).Info("HankoTenant reconciled", "tenant", s.tenant.Name, "bundle", s.bundleVersion)
	return ctrl.Result{RequeueAfter: requeueInterval}, nil
}

func markTenantSynced(s *tenantSync) {
	tenant := s.tenant
	syncTime := metav1.Now()
	conditionStatus := metav1.ConditionTrue
	message := fmt.Sprintf("bundle %s applied successfully", s.bundleVersion)
	tenant.Status.Phase = "Synced"
	if s.partial() {
		tenant.Status.Phase = "Error"
		conditionStatus = metav1.ConditionFalse
		message = "signed plan delivered partially; inspect bounded rollout findings"
	} else {
		tenant.Status.BundleVersion = s.bundleVersion
		tenant.Status.LastSync = &syncTime
	}
	tenant.Status.ObservedGeneration = tenant.Generation
	tenant.Status.TenantID = s.tenantID
	tenant.Status.ClusterID = s.credentials.ClusterID
	tenant.Status.LastReconciled = &s.now
	tenant.Status.ConnectedHub = tenant.Spec.HubEndpoint
	setTenantSyncedCondition(tenant, conditionStatus, s.appliedReason, message)
}
