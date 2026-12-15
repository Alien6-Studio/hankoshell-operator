package controller

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	hankoshv1alpha1 "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/decommission"
	"github.com/Alien6-Studio/hankoshell-operator/internal/fleetplan"
	"github.com/Alien6-Studio/hankoshell-operator/internal/hub"
	"github.com/Alien6-Studio/hankoshell-operator/internal/imagevalidator"
	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
	"github.com/Alien6-Studio/hankoshell-operator/internal/observability"
	"github.com/Alien6-Studio/hankoshell-operator/internal/selfupdate"
	"github.com/Alien6-Studio/hankoshell-operator/internal/supervision"
	"github.com/Alien6-Studio/hankoshell-operator/internal/version"
)

const (
	meshPolicyDataKey         = "policy.json"
	meshPolicyStateAnnotation = "mesh.hanko.io/state"
	hankoOperatorFieldManager = "hanko-operator"
)

// HankoTenantReconciler reconciles HankoTenant objects.
//
// +kubebuilder:rbac:groups=hanko.sh,resources=hankotenants,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=hanko.sh,resources=hankotenants/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=hanko.sh,resources=hankotenants/finalizers,verbs=update
// +kubebuilder:rbac:groups=hanko.sh,resources=hankomeshservices,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups="",resources=namespaces,resourceNames=kube-system,verbs=get
type HankoTenantReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Recorder events.EventRecorder
	Pool     *keycloak.Pool
	// APIReader bypasses cached tenant, dedicated credential and bundle target state.
	APIReader client.Reader
	// ClusterIdentityReader bypasses the namespace-scoped cache for the one
	// permitted GET of the kube-system Namespace during initial enrollment.
	ClusterIdentityReader client.Reader
	// Supervision collects the summary attached to successful heartbeats;
	// nil disables supervision reporting.
	Supervision *supervision.Collector
	// HubHTTPClient is scoped to private Hub synchronization. Enrollment uses
	// the public system trust store through hub.Enroll.
	HubHTTPClient *http.Client
	// HubTransportPolicy pins enterprise reconciliation to its private relay.
	// Nil retains the independently configurable standard installation.
	HubTransportPolicy *hub.ContinuumPolicy
	// FleetTrustConfigMapName is selected by the local operator deployment,
	// never by a Hub plan or tenant spec. Empty retains legacy behavior only
	// for tenants that have never accepted a signed plan.
	FleetTrustConfigMapName string
	// MeshPolicyConfigMapName enables the audit-only signed policy projection
	// for the HankoTenant. Empty keeps the legacy heartbeat behavior.
	MeshPolicyConfigMapName string
	// MeshPolicyConfigMapNamespace optionally targets the namespace of the
	// Continuum node DaemonSet. Cross-namespace projections must be
	// pre-provisioned and bound to the operator by exact annotations.
	MeshPolicyConfigMapNamespace string
	// MeshPolicyProjectionClient bypasses the namespace-scoped manager cache
	// for an explicitly authorized cross-namespace projection.
	MeshPolicyProjectionClient client.Client
	// Decommission names the release-owned resources this operator may remove
	// when Hub delivers a decommission command on the heartbeat. Nil keeps the
	// command pending on Hub and the operator untouched.
	Decommission *decommission.Config
	// AgentUpdate identifies this operator's own Deployment for the
	// Hub-commanded digest-pinned self-update. Nil keeps the command pending
	// on Hub and the operator untouched.
	AgentUpdate    *selfupdate.Config
	ImageValidator *imagevalidator.Validator
	// ThemeKeycloakDeploymentName binds artifact installation to the local
	// deployment's existing providers mount; remote plans cannot select it.
	ThemeKeycloakDeploymentName string

	// degradedMu guards degradedDetail.
	degradedMu sync.Mutex
	// degradedDetail remembers, per tenant, the reason of the last reported
	// failure so successful heartbeats keep reporting one stable degraded
	// state — instead of flapping between Synced and Error on every cycle
	// while a Hub command stays blocked — until a reconcile fully completes.
	degradedDetail map[types.NamespacedName]string
}

func (r *HankoTenantReconciler) rememberDegraded(tenant *hankoshv1alpha1.HankoTenant, reason string) {
	r.degradedMu.Lock()
	defer r.degradedMu.Unlock()
	if r.degradedDetail == nil {
		r.degradedDetail = make(map[types.NamespacedName]string)
	}
	r.degradedDetail[client.ObjectKeyFromObject(tenant)] = reason
}

func (r *HankoTenantReconciler) clearDegraded(tenant *hankoshv1alpha1.HankoTenant) {
	r.degradedMu.Lock()
	defer r.degradedMu.Unlock()
	delete(r.degradedDetail, client.ObjectKeyFromObject(tenant))
}

func (r *HankoTenantReconciler) degradedReason(tenant *hankoshv1alpha1.HankoTenant) (string, bool) {
	r.degradedMu.Lock()
	defer r.degradedMu.Unlock()
	reason, exists := r.degradedDetail[client.ObjectKeyFromObject(tenant)]
	return reason, exists
}

// reportConvergedStatus keeps a failed command degraded until the Hub stops
// delivering it. Once the bundle and registrations converge and no command is
// pending, refresh the snapshot before fetching the policy: the Hub requires a
// healthy snapshot and cannot clear an old local error for us.
func (r *HankoTenantReconciler) reportConvergedStatus(ctx context.Context, hubClient *hub.Client, tenant *hankoshv1alpha1.HankoTenant, status hub.OperatorStatus) (*hub.StatusAck, error) {
	ack, err := hubClient.ReportStatus(ctx, status)
	if err != nil || status.Phase != "Error" || status.Detail == "FleetPlanPartial" ||
		(ack != nil && (ack.Decommission != nil || ack.AgentUpdate != nil)) {
		return ack, err
	}
	status.Phase, status.Health, status.Detail = "Synced", "healthy", ""
	ack, err = hubClient.ReportStatus(ctx, status)
	if err == nil {
		r.clearDegraded(tenant)
	}
	return ack, err
}

// meshPolicyAuditReason reports whether a reconcile failure belongs to the
// audit-only mesh policy projection. Those failures happen after the Hub
// heartbeat, and the Hub refuses to serve the mesh policy to an operator whose
// last report was not Synced/healthy: letting them poison the sticky degraded
// state or the fleet phase would deadlock a recovering operator forever. They
// stay visible through the Synced condition and the quarantined projection.
func meshPolicyAuditReason(reason string) bool {
	switch reason {
	case "MeshPolicyStatusReportFailed", "MeshPolicyFetchFailed", "MeshPolicyProjectionFailed":
		return true
	}
	return false
}

// Reconcile runs the ordered HankoTenant synchronization steps. Each step
// keeps its fail-closed state transition and ends the cycle on refusal.
func (r *HankoTenantReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var tenant hankoshv1alpha1.HankoTenant
	if done, result, err := r.loadTenant(ctx, req, &tenant); done {
		return result, err
	}

	s := &tenantSync{tenant: &tenant, patch: client.MergeFrom(tenant.DeepCopy()), now: metav1.Now()}
	tenant.Status.LastReconciled = &s.now
	steps := []tenantSyncStep{
		r.admitTenantRouting,
		r.acquireTenantCredentials,
		r.bindTenantIdentity,
		r.refreshTenantCredential,
		r.syncTenantBundle,
		r.reportTenantStatus,
	}
	for _, step := range steps {
		if done, result, err := step(ctx, s); done {
			return result, err
		}
	}
	return r.completeTenantSync(ctx, s)
}

// executeDecommission runs the Hub-requested self-uninstall. Any refusal or
// failure is reported as an error phase so Hub keeps the command pending and
// re-delivers it on the next heartbeat; success ends with the deletion of the
// operator's own Deployment, so no requeue is scheduled.
func (r *HankoTenantReconciler) executeDecommission(
	ctx context.Context,
	tenant *hankoshv1alpha1.HankoTenant,
	patch client.Patch,
	hubClient *hub.Client,
	command *hub.DecommissionCommand,
) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	if err := command.Validate(time.Now()); err != nil {
		reason := "DecommissionInvalid"
		if errors.Is(err, hub.ErrDecommissionExpired) {
			reason = "DecommissionExpired"
		}
		return r.setError(ctx, hubClient, tenant, patch, reason, err)
	}
	if r.fleetEnabled(tenant) {
		if err := r.fleetDecommissionAuthority(ctx, tenant, command); err != nil {
			return r.setError(ctx, hubClient, tenant, patch, fleetplan.Reason(err), err)
		}
	}
	logger.Info("hub requested cluster decommission",
		"tenant", tenant.Name, "requestedAt", command.RequestedAt, "deadline", command.Deadline)

	if r.Decommission == nil {
		return r.setError(ctx, hubClient, tenant, patch, "DecommissionUnsupported",
			errors.New("this operator deployment is not configured for remote decommission; uninstall it with the reviewed manual procedure"))
	}

	config := *r.Decommission
	if strings.TrimSpace(config.Namespace) == "" {
		config.Namespace = tenant.Namespace
	}
	config.TenantName = tenant.Name
	config.CredentialSecretName = tenant.Spec.HubTokenSecretRef.Name

	// The transport is subordinate to the hub-spoke link: tearing it down is
	// part of breaking the link, executed right after the confirmation that
	// still travels over it. Without the transport release identity the
	// removal stays fail-closed and the command pending on Hub.
	if hubTransport(tenant.Spec.HubTransport) == "continuum" && config.Transport == nil {
		return r.setError(ctx, hubClient, tenant, patch, "DecommissionBlocked",
			errors.New("continuum tenant transport teardown is not configured; set the transport decommission release for this operator"))
	}
	if r.MeshPolicyConfigMapName != "" {
		config.MeshProjection = &decommission.MeshProjectionConfig{
			Namespace:     r.meshPolicyProjectionNamespace(tenant.Namespace),
			ConfigMapName: r.MeshPolicyConfigMapName,
			WriterName:    config.ReleaseName + "-mesh-policy",
		}
	}

	engine := &decommission.Engine{
		Writer:  r.Client,
		Reader:  r.ClusterIdentityReader,
		Config:  config,
		Confirm: hubClient.ConfirmDecommission,
	}
	runCtx, cancel := context.WithDeadline(ctx, command.Deadline)
	defer cancel()
	removed, err := engine.Run(runCtx)
	if errors.Is(err, decommission.ErrAfterConfirmation) {
		// The receipt is recorded and the credential surrendered: Hub cannot
		// re-deliver the command, so the residue is logged once for the
		// reviewed manual cleanup instead of looping on a revoked credential.
		logger.Error(err, "decommission confirmed with local residue", "removedResources", removed)
		return ctrl.Result{}, nil
	}
	if err != nil {
		return r.setError(ctx, hubClient, tenant, patch, "DecommissionFailed", err)
	}
	logger.Info("cluster decommission complete; operator deletion accepted", "removedResources", removed)
	return ctrl.Result{}, nil
}

// projectMeshPolicy writes the audit-only mesh policy envelope into the
// configured ConfigMap, creating it only in the tenant namespace and updating
// it only when this tenant controls it.
func (r *HankoTenantReconciler) projectMeshPolicy(
	ctx context.Context,
	tenant *hankoshv1alpha1.HankoTenant,
	tenantID, clusterID string,
	envelope []byte,
) error {
	name, namespace, err := r.meshPolicyProjectionTarget(tenant.Namespace, envelope)
	if err != nil {
		return err
	}
	projectionClient := r.meshPolicyProjectionClient()
	var configMap corev1.ConfigMap
	err = projectionClient.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &configMap)
	if apierrors.IsNotFound(err) {
		return r.createMeshPolicyProjection(ctx, projectionClient, tenant, name, namespace, meshPolicyProjectionLabels(tenantID, clusterID), envelope)
	}
	if err != nil {
		return fmt.Errorf("get mesh policy ConfigMap: %w", err)
	}
	if !authorizedMeshPolicyProjection(&configMap, tenant) {
		return fmt.Errorf("mesh policy ConfigMap %q is not controlled by HankoTenant %q", name, tenant.Name)
	}
	configMap.Data = map[string]string{meshPolicyDataKey: string(envelope)}
	configMap.BinaryData = nil
	mergeMeshPolicyProjectionLabels(&configMap, meshPolicyProjectionLabels(tenantID, clusterID))
	if configMap.Annotations == nil {
		configMap.Annotations = make(map[string]string)
	}
	configMap.Annotations["mesh.hanko.io/mode"] = "audit-only"
	configMap.Annotations[meshPolicyStateAnnotation] = "current"
	if err := projectionClient.Update(ctx, &configMap); err != nil {
		return fmt.Errorf("update mesh policy ConfigMap: %w", err)
	}
	return nil
}

func (r *HankoTenantReconciler) meshPolicyProjectionTarget(tenantNamespace string, envelope []byte) (string, string, error) {
	name := strings.TrimSpace(r.MeshPolicyConfigMapName)
	if problems := validation.IsDNS1123Subdomain(name); len(problems) != 0 {
		return "", "", fmt.Errorf("mesh policy ConfigMap name is invalid: %s", strings.Join(problems, "; "))
	}
	namespace := r.meshPolicyProjectionNamespace(tenantNamespace)
	if problems := validation.IsDNS1123Label(namespace); len(problems) != 0 {
		return "", "", fmt.Errorf("mesh policy ConfigMap namespace is invalid: %s", strings.Join(problems, "; "))
	}
	if len(envelope) == 0 || len(envelope) > 1<<20 || !json.Valid(envelope) {
		return "", "", fmt.Errorf("mesh policy envelope is empty, oversized, or invalid JSON")
	}
	return name, namespace, nil
}

func (r *HankoTenantReconciler) createMeshPolicyProjection(
	ctx context.Context,
	projectionClient client.Client,
	tenant *hankoshv1alpha1.HankoTenant,
	name, namespace string,
	labels map[string]string,
	envelope []byte,
) error {
	if namespace != tenant.Namespace {
		return fmt.Errorf("cross-namespace mesh policy ConfigMap %q must be pre-provisioned", name)
	}
	configMap := corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Data:       map[string]string{meshPolicyDataKey: string(envelope)},
	}
	configMap.Labels = labels
	configMap.Annotations = map[string]string{"mesh.hanko.io/mode": "audit-only", meshPolicyStateAnnotation: "current"}
	if err := controllerutil.SetControllerReference(tenant, &configMap, r.Scheme); err != nil {
		return fmt.Errorf("set mesh policy ConfigMap owner: %w", err)
	}
	if err := projectionClient.Create(ctx, &configMap); err != nil {
		return fmt.Errorf("create mesh policy ConfigMap: %w", err)
	}
	return nil
}

// mergeMeshPolicyProjectionLabels keeps a pre-provisioned managed-by label.
func mergeMeshPolicyProjectionLabels(configMap *corev1.ConfigMap, labels map[string]string) {
	if configMap.Labels == nil {
		configMap.Labels = make(map[string]string)
	}
	for key, value := range labels {
		if key == "app.kubernetes.io/managed-by" && configMap.Labels[key] != "" {
			continue
		}
		configMap.Labels[key] = value
	}
}

func (r *HankoTenantReconciler) meshPolicyProjectionNamespace(tenantNamespace string) string {
	if namespace := strings.TrimSpace(r.MeshPolicyConfigMapNamespace); namespace != "" {
		return namespace
	}
	return tenantNamespace
}

func (r *HankoTenantReconciler) meshPolicyProjectionClient() client.Client {
	if r.MeshPolicyProjectionClient != nil {
		return r.MeshPolicyProjectionClient
	}
	return r.Client
}

func authorizedMeshPolicyProjection(configMap *corev1.ConfigMap, tenant *hankoshv1alpha1.HankoTenant) bool {
	if configMap.Namespace == tenant.Namespace {
		return metav1.IsControlledBy(configMap, tenant)
	}
	annotations := configMap.GetAnnotations()
	return annotations["mesh.hanko.io/projection"] == hankoOperatorFieldManager &&
		annotations["mesh.hanko.io/operator-namespace"] == tenant.Namespace &&
		annotations["mesh.hanko.io/tenant-name"] == tenant.Name
}

func meshPolicyProjectionLabels(tenantID, clusterID string) map[string]string {
	return map[string]string{
		"app.kubernetes.io/managed-by": hankoOperatorFieldManager,
		"mesh.hanko.io/tenant-sha256":  sha256LabelValue(tenantID),
		"mesh.hanko.io/cluster-sha256": sha256LabelValue(clusterID),
	}
}

func sha256LabelValue(value string) string {
	digest := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func (r *HankoTenantReconciler) quarantineMeshPolicyProjection(ctx context.Context, tenant *hankoshv1alpha1.HankoTenant) {
	if r.MeshPolicyConfigMapName == "" {
		return
	}
	projectionClient := r.meshPolicyProjectionClient()
	var configMap corev1.ConfigMap
	if err := projectionClient.Get(ctx, types.NamespacedName{
		Namespace: r.meshPolicyProjectionNamespace(tenant.Namespace), Name: r.MeshPolicyConfigMapName,
	}, &configMap); err != nil {
		return
	}
	if !authorizedMeshPolicyProjection(&configMap, tenant) {
		return
	}
	configMap.Data = map[string]string{meshPolicyDataKey: "{}"}
	configMap.BinaryData = nil
	if configMap.Annotations == nil {
		configMap.Annotations = make(map[string]string)
	}
	configMap.Annotations[meshPolicyStateAnnotation] = "quarantined"
	_ = projectionClient.Update(ctx, &configMap)
}

// collectMeshRegistrations joins the ready HankoMeshService registrations of
// this tenant identity and refuses duplicate workload IDs or audiences.
func (r *HankoTenantReconciler) collectMeshRegistrations(ctx context.Context, tenant *hankoshv1alpha1.HankoTenant, tenantID, clusterID string) ([]hub.MeshRegistration, error) {
	var registrations hankoshv1alpha1.HankoMeshServiceList
	if err := r.List(ctx, &registrations, client.InNamespace(tenant.Namespace)); err != nil {
		return nil, fmt.Errorf("list HankoMeshService registrations: %w", err)
	}
	result := make([]hub.MeshRegistration, 0, len(registrations.Items))
	workloadIDs := make(map[string]string)
	audiences := make(map[string]string)
	for index := range registrations.Items {
		registration := &registrations.Items[index]
		if !meshRegistrationReady(registration, tenant.Name, tenantID, clusterID) {
			continue
		}
		if err := claimMeshIdentity(workloadIDs, "workload ID", registration.Status.WorkloadID, registration.Name); err != nil {
			return nil, err
		}
		if err := claimMeshIdentity(audiences, "audience", registration.Status.Audience, registration.Name); err != nil {
			return nil, err
		}
		entry, err := meshRegistrationSnapshot(registration)
		if err != nil {
			return nil, err
		}
		result = append(result, entry)
	}
	if len(result) > 4096 {
		return nil, fmt.Errorf("mesh registration snapshot exceeds 4096 services")
	}
	sort.Slice(result, func(left, right int) bool {
		if result[left].Namespace != result[right].Namespace {
			return result[left].Namespace < result[right].Namespace
		}
		return result[left].Name < result[right].Name
	})
	return result, nil
}

func meshRegistrationReady(registration *hankoshv1alpha1.HankoMeshService, tenantName, tenantID, clusterID string) bool {
	status := registration.Status
	return registration.Spec.TenantRef == tenantName && status.Phase == "Ready" &&
		status.ObservedGeneration == registration.Generation &&
		status.TenantID == tenantID && status.ClusterID == clusterID &&
		status.ReceiverNodeUIDs != nil
}

func claimMeshIdentity(owners map[string]string, kind, value, name string) error {
	if previous, exists := owners[value]; exists {
		return fmt.Errorf("mesh services %q and %q resolve to duplicate %s %q", previous, name, kind, value)
	}
	owners[value] = name
	return nil
}

func meshRegistrationSnapshot(registration *hankoshv1alpha1.HankoMeshService) (hub.MeshRegistration, error) {
	status := registration.Status
	ports, err := meshPorts(registration.Name, "resolved port", status.ResolvedPorts)
	if err != nil {
		return hub.MeshRegistration{}, err
	}
	egress := make([]hub.MeshEgress, len(status.ResolvedEgress))
	for egressIndex := range status.ResolvedEgress {
		resolvedEgress := status.ResolvedEgress[egressIndex]
		egressPorts, err := meshPorts(registration.Name, "reviewed egress port", resolvedEgress.Ports)
		if err != nil {
			return hub.MeshRegistration{}, err
		}
		egress[egressIndex] = hub.MeshEgress{
			Namespace: resolvedEgress.Namespace, ServiceName: resolvedEgress.ServiceName,
			ServiceUID: resolvedEgress.ServiceUID, Ports: egressPorts,
		}
	}
	return hub.MeshRegistration{
		Name: registration.Name, Namespace: registration.Namespace,
		Realm:       status.Realm,
		IdentityRef: registration.Spec.IdentityRef, ResourceServerRef: registration.Spec.ResourceServerRef,
		WorkloadID: status.WorkloadID, Audience: status.Audience,
		ServiceName: registration.Spec.ServiceRef, ServiceUID: status.ServiceUID,
		ServiceAccountName: registration.Spec.WorkloadServiceAccountRef,
		ServiceAccountUID:  status.WorkloadServiceAccountUID,
		SelectorSHA256:     status.SelectorSHA256,
		EnforcementMode:    status.EnforcementMode,
		ReceiverNodeUIDs:   append([]string{}, status.ReceiverNodeUIDs...),
		Ports:              ports,
		Egress:             egress,
	}, nil
}

func meshPorts(name, kind string, resolved []hankoshv1alpha1.MeshServicePort) ([]hub.MeshPort, error) {
	ports := make([]hub.MeshPort, len(resolved))
	for index, port := range resolved {
		if port.Port < 1 || port.Port > 65535 {
			return nil, fmt.Errorf("mesh service %q has invalid %s %d", name, kind, port.Port)
		}
		ports[index] = hub.MeshPort{Protocol: port.Protocol, Port: uint16(port.Port)}
	}
	return ports, nil
}

type storedHubCredentials struct {
	Token           string
	TenantID        string
	ClusterID       string
	ExpiresAt       time.Time
	RotationID      string
	RotationPending bool
}

const credentialRotationLeadTime = 6 * time.Hour

// enrollWithHub exchanges the single-use enrollment token referenced by
// spec.hubEnrollSecretRef for a bounded Hub credential and persists it in the
// Secret referenced by spec.hubTokenSecretRef.
func (r *HankoTenantReconciler) enrollWithHub(ctx context.Context, tenant *hankoshv1alpha1.HankoTenant) (storedHubCredentials, error) {
	identity, err := r.enrollmentIdentity(ctx, tenant.Spec.ClusterName)
	if err != nil {
		return storedHubCredentials{}, err
	}
	enrollToken, err := r.readSecret(ctx, tenant.Namespace, tenant.Spec.HubEnrollSecretRef.Name, "enroll_token")
	if err != nil {
		return storedHubCredentials{}, err
	}
	enrollmentEndpoint := tenant.Spec.HubEnrollmentEndpoint
	if enrollmentEndpoint == "" {
		enrollmentEndpoint = tenant.Spec.HubEndpoint
	}
	var res *hub.EnrollResult
	if r.HubTransportPolicy != nil {
		res, err = r.HubTransportPolicy.Enroll(ctx, enrollToken, identity)
	} else {
		res, err = hub.EnrollWithIdentity(ctx, enrollmentEndpoint, enrollToken, identity)
	}
	if err != nil {
		return storedHubCredentials{}, err
	}
	if tenant.Spec.HubTenantID != "" && tenant.Spec.HubTenantID != res.TenantID {
		return storedHubCredentials{TenantID: res.TenantID, ClusterID: res.ClusterID}, fmt.Errorf("enrolled identity belongs to tenant %q, spec declares %q; recover or revoke this identity before another enrollment", res.TenantID, tenant.Spec.HubTenantID)
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      tenant.Spec.HubTokenSecretRef.Name,
			Namespace: tenant.Namespace,
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			"hub_token":  []byte(res.Token),
			"tenant_id":  []byte(res.TenantID),
			"cluster_id": []byte(res.ClusterID),
			"expires_at": []byte(res.ExpiresAt.Format(time.RFC3339Nano)),
		},
	}
	if err := r.Create(ctx, secret); err != nil {
		return storedHubCredentials{TenantID: res.TenantID, ClusterID: res.ClusterID}, fmt.Errorf("persist hub credentials in secret %q: %w; recover this enrolled identity before retrying", secret.Name, err)
	}
	log.FromContext(ctx).Info("enrolled with hub", "tenantID", res.TenantID, "clusterID", res.ClusterID)
	return storedHubCredentials{Token: res.Token, TenantID: res.TenantID, ClusterID: res.ClusterID, ExpiresAt: res.ExpiresAt}, nil
}

func (r *HankoTenantReconciler) readHubCredentials(ctx context.Context, namespace, name string) (storedHubCredentials, error) {
	var secret corev1.Secret
	if err := r.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &secret); err != nil {
		return storedHubCredentials{}, err
	}
	credentials := storedHubCredentials{
		Token:      string(secret.Data["hub_token"]),
		TenantID:   string(secret.Data["tenant_id"]),
		ClusterID:  string(secret.Data["cluster_id"]),
		RotationID: string(secret.Data["rotation_id"]),
	}
	if credentials.Token == "" {
		return storedHubCredentials{}, fmt.Errorf("secret %q has no non-empty key %q", name, "hub_token")
	}
	if value := string(secret.Data["expires_at"]); value != "" {
		expiresAt, err := time.Parse(time.RFC3339Nano, value)
		if err != nil {
			return storedHubCredentials{}, fmt.Errorf("secret %q has invalid expires_at: %w", name, err)
		}
		credentials.ExpiresAt = expiresAt
	}
	if value := string(secret.Data["rotation_pending"]); value != "" {
		if value != "true" {
			return storedHubCredentials{}, fmt.Errorf("secret %q has invalid rotation_pending marker", name)
		}
		credentials.RotationPending = true
		if credentials.RotationID == "" {
			return storedHubCredentials{}, fmt.Errorf("secret %q marks a pending rotation without rotation_id", name)
		}
	}
	return credentials, nil
}

// ensureHubCredential runs the ordered two-phase credential rotation: confirm
// a pending rotation, otherwise reserve a rotation ID, prepare and persist the
// new credential as pending, confirm it, then clear the rotation state.
func (r *HankoTenantReconciler) ensureHubCredential(
	ctx context.Context,
	tenant *hankoshv1alpha1.HankoTenant,
	credentials storedHubCredentials,
	tenantID string,
) (storedHubCredentials, error) {
	secretKey := types.NamespacedName{Namespace: tenant.Namespace, Name: tenant.Spec.HubTokenSecretRef.Name}
	var secret corev1.Secret
	if err := r.loadHubCredentialSecret(ctx, secretKey, &secret, "load Hub credential secret for rotation"); err != nil {
		return storedHubCredentials{}, err
	}

	if credentials.RotationPending {
		if err := r.tenantHubClient(tenant, tenantID, credentials.Token).ConfirmRotation(ctx); err != nil {
			return storedHubCredentials{}, err
		}
		return r.clearHubCredentialRotation(ctx, &secret, credentials)
	}

	if credentials.RotationID == "" && !credentials.ExpiresAt.IsZero() && time.Until(credentials.ExpiresAt) > credentialRotationLeadTime {
		return credentials, nil
	}

	if err := r.reserveHubCredentialRotation(ctx, &secret, &credentials); err != nil {
		return storedHubCredentials{}, err
	}
	rotated, err := r.prepareHubCredentialRotation(ctx, tenant, tenantID, credentials)
	if err != nil {
		return storedHubCredentials{}, err
	}
	if err := r.persistPendingHubCredential(ctx, secretKey, &secret, rotated, credentials.RotationID); err != nil {
		return storedHubCredentials{}, err
	}

	credentials.Token = rotated.Token
	credentials.TenantID = rotated.TenantID
	credentials.ClusterID = rotated.ClusterID
	credentials.ExpiresAt = rotated.ExpiresAt
	credentials.RotationPending = true
	if err := r.tenantHubClient(tenant, tenantID, credentials.Token).ConfirmRotation(ctx); err != nil {
		return storedHubCredentials{}, err
	}

	if err := r.Get(ctx, secretKey, &secret); err != nil {
		return storedHubCredentials{}, fmt.Errorf("reload Hub credential secret after confirmation: %w", err)
	}
	return r.clearHubCredentialRotation(ctx, &secret, credentials)
}

func (r *HankoTenantReconciler) loadHubCredentialSecret(ctx context.Context, key types.NamespacedName, secret *corev1.Secret, action string) error {
	if err := r.Get(ctx, key, secret); err != nil {
		return fmt.Errorf("%s: %w", action, err)
	}
	if secret.Data == nil {
		secret.Data = map[string][]byte{}
	}
	return nil
}

func (r *HankoTenantReconciler) clearHubCredentialRotation(ctx context.Context, secret *corev1.Secret, credentials storedHubCredentials) (storedHubCredentials, error) {
	delete(secret.Data, "rotation_id")
	delete(secret.Data, "rotation_pending")
	if err := r.Update(ctx, secret); err != nil {
		return storedHubCredentials{}, fmt.Errorf("clear confirmed Hub credential rotation state: %w", err)
	}
	credentials.RotationID = ""
	credentials.RotationPending = false
	return credentials, nil
}

// reserveHubCredentialRotation persists a rotation ID before contacting the
// Hub so a retried prepare stays idempotent.
func (r *HankoTenantReconciler) reserveHubCredentialRotation(ctx context.Context, secret *corev1.Secret, credentials *storedHubCredentials) error {
	if credentials.RotationID != "" {
		return nil
	}
	rotationID, err := newRotationID()
	if err != nil {
		return err
	}
	credentials.RotationID = rotationID
	secret.Data["rotation_id"] = []byte(rotationID)
	if err := r.Update(ctx, secret); err != nil {
		return fmt.Errorf("persist Hub credential rotation ID: %w", err)
	}
	return nil
}

func (r *HankoTenantReconciler) prepareHubCredentialRotation(
	ctx context.Context,
	tenant *hankoshv1alpha1.HankoTenant,
	tenantID string,
	credentials storedHubCredentials,
) (*hub.EnrollResult, error) {
	rotated, err := r.tenantHubClient(tenant, tenantID, credentials.Token).PrepareRotation(ctx, credentials.RotationID)
	if err != nil {
		return nil, err
	}
	if rotated.TenantID != tenantID {
		return nil, fmt.Errorf("rotated credential belongs to tenant %q, want %q", rotated.TenantID, tenantID)
	}
	if credentials.ClusterID != "" && rotated.ClusterID != credentials.ClusterID {
		return nil, fmt.Errorf("rotated credential belongs to cluster %q, want %q", rotated.ClusterID, credentials.ClusterID)
	}
	return rotated, nil
}

func (r *HankoTenantReconciler) persistPendingHubCredential(
	ctx context.Context,
	key types.NamespacedName,
	secret *corev1.Secret,
	rotated *hub.EnrollResult,
	rotationID string,
) error {
	if err := r.loadHubCredentialSecret(ctx, key, secret, "reload Hub credential secret after rotation prepare"); err != nil {
		return err
	}
	secret.Data["hub_token"] = []byte(rotated.Token)
	secret.Data["tenant_id"] = []byte(rotated.TenantID)
	secret.Data["cluster_id"] = []byte(rotated.ClusterID)
	secret.Data["expires_at"] = []byte(rotated.ExpiresAt.Format(time.RFC3339Nano))
	secret.Data["rotation_id"] = []byte(rotationID)
	secret.Data["rotation_pending"] = []byte("true")
	if err := r.Update(ctx, secret); err != nil {
		return fmt.Errorf("persist pending Hub credential: %w", err)
	}
	return nil
}

func newRotationID() (string, error) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate Hub credential rotation ID: %w", err)
	}
	return "rot_" + hex.EncodeToString(raw), nil
}

func (r *HankoTenantReconciler) tenantReader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

func (r *HankoTenantReconciler) registerTenantKeycloak(ctx context.Context, tenant *hankoshv1alpha1.HankoTenant) (reason string, err error) {
	tenantKey := tenant.Namespace + "/" + tenant.Name
	// Invalid current credentials must not retain a previously valid connection.
	defer func() {
		if err != nil {
			r.Pool.Remove(tenantKey)
		}
	}()
	switch tenant.Spec.IsolationMode {
	case "", "realm":
		r.registerRealmIsolation(tenant, tenantKey)
		return "", nil
	case "keycloak", "cluster":
	default:
		return "KeycloakIsolationInvalid", fmt.Errorf("unsupported Keycloak isolation mode")
	}
	if r.Pool == nil {
		return "TenantClientUnavailable", fmt.Errorf("keycloak client registry is unavailable")
	}
	values, caPEM, reason, err := r.dedicatedKeycloakCredentials(ctx, tenant)
	if err != nil {
		return reason, err
	}
	kc, err := keycloak.NewForOperator(values[0], values[1], values[2], caPEM)
	if err != nil {
		return "KeycloakTransportInvalid", err
	}
	if r.HubTransportPolicy != nil {
		if err := kc.RequireHTTPS(); err != nil {
			return "EnterpriseKeycloakHTTPSRequired", err
		}
	}
	if r.fleetEnabled(tenant) {
		kc = r.guardedFleetClient(tenant, kc)
	}
	r.Pool.Register(tenantKey, kc)
	log.FromContext(ctx).Info("registered dedicated Keycloak client", "tenantKey", tenantKey)
	return "", nil
}

// registerRealmIsolation registers the shared client, behind the fleet guard
// when the fleet is enabled.
func (r *HankoTenantReconciler) registerRealmIsolation(tenant *hankoshv1alpha1.HankoTenant, tenantKey string) {
	if r.fleetEnabled(tenant) {
		r.Pool.Register(tenantKey, r.guardedFleetClient(tenant, r.Pool.Get("")))
		return
	}
	r.Pool.RegisterShared(tenantKey)
}

// dedicatedKeycloakCredentials reads the URL, client identifier and secret of
// the dedicated Keycloak, with the optional custom CA. A failure carries the
// condition reason.
func (r *HankoTenantReconciler) dedicatedKeycloakCredentials(ctx context.Context, tenant *hankoshv1alpha1.HankoTenant) ([]string, []byte, string, error) {
	if tenant.Spec.KeycloakSecretRef == nil || tenant.Spec.KeycloakSecretRef.Name == "" {
		return nil, nil, "KeycloakSecretRefMissing", fmt.Errorf("isolationMode %q requires keycloakSecretRef", tenant.Spec.IsolationMode)
	}
	var secret corev1.Secret
	if err := r.tenantReader().Get(ctx, types.NamespacedName{Namespace: tenant.Namespace, Name: tenant.Spec.KeycloakSecretRef.Name}, &secret); err != nil {
		return nil, nil, "KeycloakSecretReadFailed", fmt.Errorf("cannot read dedicated Keycloak credential Secret")
	}
	values := make([]string, 3)
	for index, key := range []string{"HANKO_KEYCLOAK_URL", "HANKO_KC_CLIENT_ID", "HANKO_KC_CLIENT_SECRET"} {
		if len(secret.Data[key]) == 0 {
			return nil, nil, "KeycloakSecretReadFailed", fmt.Errorf("dedicated Keycloak credential Secret requires nonempty %s", key)
		}
		values[index] = string(secret.Data[key])
	}
	caPEM, customCA := secret.Data["ca.crt"]
	if customCA && len(caPEM) == 0 {
		return nil, nil, "KeycloakTransportInvalid", errors.New("dedicated Keycloak CA must be nonempty")
	}
	return values, caPEM, "", nil
}

// tenantRefusalRecorded reports whether the Synced condition already carries
// this refusal for the current generation.
func tenantRefusalRecorded(tenant *hankoshv1alpha1.HankoTenant, reason string) bool {
	for _, c := range tenant.Status.Conditions {
		if c.Type == "Synced" && c.Status == metav1.ConditionFalse && c.Reason == reason && c.ObservedGeneration == tenant.Generation {
			return true
		}
	}
	return false
}

func (r *HankoTenantReconciler) setError(
	ctx context.Context,
	hubClient *hub.Client,
	tenant *hankoshv1alpha1.HankoTenant,
	patch client.Patch,
	reason string,
	err error,
) (ctrl.Result, error) {
	if r.fleetEnabled(tenant) {
		err = fleetplan.Refusal(reason)
	}
	log.FromContext(ctx).Error(err, "tenant reconcile error", "reason", reason)
	if !meshPolicyAuditReason(reason) {
		r.rememberDegraded(tenant, reason)
	}
	r.quarantineMeshPolicyProjection(ctx, tenant)
	tenant.Status.Phase = "Error"
	tenant.Status.ObservedGeneration = tenant.Generation
	changed := !tenantRefusalRecorded(tenant, reason)
	setTenantSyncedCondition(tenant, metav1.ConditionFalse, reason, err.Error())
	if patchErr := r.Status().Patch(ctx, tenant, patch); patchErr != nil {
		log.FromContext(ctx).Error(patchErr, "patch tenant status after error")
	} else if changed && r.Recorder != nil {
		r.Recorder.Eventf(tenant, nil, corev1.EventTypeWarning, observability.TenantRefusalReason(reason), "Reconcile", "%s", "Tenant reconciliation refused; inspect condition reason")
	}
	// Best-effort degraded report so the fleet view reflects the failure
	// instead of showing the last successful phase until staleness kicks in.
	// Only the error reason is sent — never the full error, which may embed
	// resource names or endpoints the hub has no need to store. Audit-only
	// mesh policy failures are excluded: reporting Error for them would make
	// the Hub keep refusing the policy that the next cycle needs to recover.
	if hubClient != nil && !meshPolicyAuditReason(reason) {
		emptyMeshRegistrations := []hub.MeshRegistration{}
		if _, reportErr := hubClient.ReportStatus(ctx, hub.OperatorStatus{
			TenantID:          tenant.Spec.HubTenantID,
			BundleVersion:     tenant.Status.BundleVersion,
			Phase:             "Error",
			AgentVersion:      version.Agent,
			Transport:         hubTransport(tenant.Spec.HubTransport),
			Health:            "degraded",
			Detail:            reason,
			MeshRegistrations: &emptyMeshRegistrations,
			FleetPlan:         fleetEvidence(tenant),
			FleetRollout:      fleetRolloutEvidence(tenant),
		}); reportErr != nil {
			if r.fleetEnabled(tenant) {
				reportErr = fleetplan.Refusal("FleetHubStatusUnavailable")
			}
			log.FromContext(ctx).Error(reportErr, "report degraded status to hub (non-fatal)")
		}
	}
	// The Result alone carries the retry cadence. Returning an error as well
	// would make controller-runtime discard the Result and requeue with its
	// own exponential backoff starting near zero, flooding Hub with
	// alternating status reports while a command stays blocked.
	return ctrl.Result{RequeueAfter: requeueOnError}, nil
}

func hubTransport(value string) string {
	if value == "continuum" {
		return value
	}
	return "direct"
}

func (r *HankoTenantReconciler) readSecret(ctx context.Context, namespace, name, key string) (string, error) {
	var s corev1.Secret
	if err := r.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &s); err != nil {
		return "", fmt.Errorf("get secret %q: %w", name, err)
	}
	val, ok := s.Data[key]
	if !ok {
		return "", fmt.Errorf("secret %q has no key %q", name, key)
	}
	return string(val), nil
}

// SetupWithManager registers the reconciler with the controller manager.
func (r *HankoTenantReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.APIReader == nil {
		r.APIReader = mgr.GetAPIReader()
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&hankoshv1alpha1.HankoTenant{}).
		WithEventFilter(tenantIntentPredicate()).
		Complete(observeReconciler("HankoTenant", r))
}

func (r *HankoTenantReconciler) fleetEnabled(tenant *hankoshv1alpha1.HankoTenant) bool {
	return r.FleetTrustConfigMapName != "" || tenant.Status.FleetPlan != nil
}

func (r *HankoTenantReconciler) guardedFleetClient(tenant *hankoshv1alpha1.HankoTenant, kc *keycloak.Client) *keycloak.Client {
	registered := tenant.DeepCopy()
	return kc.WithMutationGuard(func(ctx context.Context) error { return r.fleetProviderAuthority(ctx, registered) })
}

func tenantIntentPredicate() predicate.Predicate {
	return predicate.Or(predicate.GenerationChangedPredicate{}, predicate.AnnotationChangedPredicate{}, predicate.LabelChangedPredicate{})
}
