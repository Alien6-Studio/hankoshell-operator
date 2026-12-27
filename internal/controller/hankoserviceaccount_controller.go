package controller

import (
	"context"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	hankoshv1alpha1 "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/credentialname"
	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
	"github.com/Alien6-Studio/hankoshell-operator/internal/workloadbinding"
)

const saFinalizerName = "hanko.sh/sa-cleanup"

// HankoServiceAccountReconciler reconciles HankoServiceAccount objects.
//
// +kubebuilder:rbac:groups=hanko.sh,resources=hankoserviceaccounts,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=hanko.sh,resources=hankoserviceaccounts/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=hanko.sh,resources=hankoserviceaccounts/finalizers,verbs=update
// +kubebuilder:rbac:groups=hanko.sh,resources=hankoapplications,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch;create;update;patch;delete
type HankoServiceAccountReconciler struct {
	APIReader     client.Reader
	RuntimeClient client.Client
	WorkloadTrust *HankoWorkloadTrustReconciler
	client.Client
	// OwnershipReader should be the manager's uncached API reader in production.
	// An authoritative read closes the cache-staleness window before any client
	// adoption, secret recovery, rotation or deletion.
	OwnershipReader client.Reader
	// ProtectedClientIDs mirrors the API control-plane authorized-client list.
	// Comparisons are whitespace-normalized but remain case-sensitive because
	// OAuth client identifiers are case-sensitive.
	ProtectedClientIDs []string
	// ProtectedRealm scopes ProtectedClientIDs to the fleet authority realm. A
	// tenant realm may legitimately use the same client ID without inheriting
	// fleet-level authority or being blocked by this guard.
	ProtectedRealm string
	Scheme         *runtime.Scheme
	Pool           *keycloak.Pool
	Recorder       events.EventRecorder
}

func (r *HankoServiceAccountReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var sa hankoshv1alpha1.HankoServiceAccount
	if err := r.Get(ctx, req.NamespacedName, &sa); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if r.APIReader == nil {
		r.APIReader = r.Client
	}
	if handled, result, err := r.routeServiceAccountAuthentication(ctx, &sa); handled {
		return result, err
	}
	if handled, result, err := r.releaseWorkloadRuntime(ctx, &sa, req); handled {
		return result, err
	}

	kc := kcForObject(r.Pool, sa.Namespace, sa.Labels)
	if handled, result, err := reconcileTenantClient(ctx, r.Client, &sa, kc); handled {
		return result, err
	}
	observe := effectiveServiceAccountMode(&sa) == ModeObserve
	if !observe {
		if handled, result, err := r.gateServiceAccountOwnership(ctx, &sa, kc); handled {
			return result, err
		}
	}

	if handled, result, err := reconcileOwnershipAcquisition(ctx, r.Client, r.APIReader, &sa, kc, r.serviceAccountAcquisitionGuard); handled {
		return result, err
	}

	// ── Deletion path ─────────────────────────────────────────────────────────
	if !sa.DeletionTimestamp.IsZero() {
		return r.reconcileServiceAccountDeletion(ctx, &sa, kc, observe)
	}

	// ── Ensure finalizer ──────────────────────────────────────────────────────
	// Imported service accounts are inventory only: never retrieve or rotate
	// their secrets and never change or delete their Keycloak client.
	if observe {
		return r.prepareServiceAccountObserve(ctx, &sa, kc)
	}

	if handled, result, err := r.guardExistingServiceAccountClient(ctx, &sa, kc); handled {
		return result, err
	}
	if !controllerutil.ContainsFinalizer(&sa, saFinalizerName) {
		controllerutil.AddFinalizer(&sa, saFinalizerName)
		if err := r.Update(ctx, &sa); err != nil {
			return ctrl.Result{}, fmt.Errorf("add SA finalizer: %w", err)
		}
	}

	return r.reconcileManagedServiceAccount(ctx, &sa, kc)
}

// guardExistingServiceAccountClient refuses to manage a native client that is
// foreign or uses another authentication method.
func (r *HankoServiceAccountReconciler) guardExistingServiceAccountClient(ctx context.Context, sa *hankoshv1alpha1.HankoServiceAccount, kc *keycloak.Client) (bool, ctrl.Result, error) {
	existing, err := kc.GetApplication(ctx, sa.Spec.RealmRef, sa.Spec.ClientID)
	if err != nil {
		return true, ctrl.Result{RequeueAfter: requeueOnError}, err
	}
	if existing != nil && !keycloak.ServiceAccountOwned(existing, string(sa.UID)) {
		result, err := r.recordServiceAccountOwnershipConflict(ctx, sa, "existing unmarked or foreign M2M client requires explicit reviewed acquisition")
		return true, result, err
	}
	if existing != nil && existing.ClientAuthenticatorType != "" && existing.ClientAuthenticatorType != "client-secret" {
		result, err := r.recordServiceAccountOwnershipConflict(ctx, sa, "native authentication method requires a separately reviewed transition before Secret reconciliation")
		return true, result, err
	}
	return false, ctrl.Result{}, nil
}

// routeServiceAccountAuthentication hands accounts with a transition or a
// workload binding to their dedicated reconcilers.
func (r *HankoServiceAccountReconciler) routeServiceAccountAuthentication(ctx context.Context, sa *hankoshv1alpha1.HankoServiceAccount) (bool, ctrl.Result, error) {
	if authenticationTransitionAuthorityMissing(sa) {
		result, err := r.authenticationTransitionResult(ctx, sa, nil, nil, "AuthenticationAuthorityRequired")
		return true, result, err
	}
	if sa.Spec.Authentication != nil && sa.Spec.Authentication.Mode == "Secret" && sa.Spec.Authentication.FallbackBinding != nil {
		result, err := r.reconcileServiceAccountFallback(ctx, sa)
		return true, result, err
	}
	if workloadbinding.KubernetesMode(sa) {
		result, err := r.reconcileWorkloadServiceAccount(ctx, sa)
		return true, result, err
	}
	return false, ctrl.Result{}, nil
}

// releaseWorkloadRuntime removes leftover workload runtime state from an
// account that no longer uses Kubernetes authentication.
func (r *HankoServiceAccountReconciler) releaseWorkloadRuntime(ctx context.Context, sa *hankoshv1alpha1.HankoServiceAccount, req ctrl.Request) (bool, ctrl.Result, error) {
	if sa.Annotations[workloadbinding.JournalKey] == "" && !controllerutil.ContainsFinalizer(sa, workloadbinding.RuntimeFinalizer) {
		return false, ctrl.Result{}, nil
	}
	if effectiveServiceAccountMode(sa) == ModeObserve {
		result, err := r.workloadAccountStatus(ctx, sa, nil, nil, "ObserveOnly")
		return true, result, err
	}
	if err := r.workloadDelivery(nil).Cleanup(ctx, sa); err != nil {
		result, err := r.workloadAccountStatus(ctx, sa, nil, nil, workloadbinding.Reason(err))
		return true, result, err
	}
	if err := r.APIReader.Get(ctx, req.NamespacedName, sa); err != nil {
		return true, ctrl.Result{}, err
	}
	controllerutil.RemoveFinalizer(sa, workloadbinding.RuntimeFinalizer)
	if err := r.Update(ctx, sa); err != nil {
		return true, ctrl.Result{}, err
	}
	return false, ctrl.Result{}, nil
}

// gateServiceAccountOwnership stops reconciliation when another resource
// deterministically owns the client.
func (r *HankoServiceAccountReconciler) gateServiceAccountOwnership(ctx context.Context, sa *hankoshv1alpha1.HankoServiceAccount, kc *keycloak.Client) (bool, ctrl.Result, error) {
	ownershipConflict, err := r.serviceAccountOwnershipConflict(ctx, sa, kc)
	if err != nil {
		return true, ctrl.Result{RequeueAfter: requeueOnError}, fmt.Errorf("check M2M client ownership for %q: %w", sa.Spec.ClientID, err)
	}
	if ownershipConflict == "" {
		return false, ctrl.Result{}, nil
	}
	if !sa.DeletionTimestamp.IsZero() {
		result, err := r.releaseConflictingServiceAccount(ctx, sa, ownershipConflict)
		return true, result, err
	}
	result, err := r.recordServiceAccountOwnershipConflict(ctx, sa, ownershipConflict)
	return true, result, err
}

func (r *HankoServiceAccountReconciler) serviceAccountOwnershipConflict(ctx context.Context, sa *hankoshv1alpha1.HankoServiceAccount, kc *keycloak.Client) (string, error) {
	clientID := strings.TrimSpace(sa.Spec.ClientID)
	if message := r.protectedClientConflict(sa, kc, clientID); message != "" {
		return message, nil
	}
	candidates, err := r.serviceAccountOwnershipCandidates(ctx, sa, clientID)
	if err != nil {
		return "", err
	}
	winner := clientOwnershipWinner(candidates)
	if winner.kind != "HankoServiceAccount" || winner.name != sa.Name {
		return fmt.Sprintf("%s %q is the deterministic owner of realm %q client %q", winner.kind, winner.name, sa.Spec.RealmRef, sa.Spec.ClientID), nil
	}
	return "", nil
}

// protectedClientConflict reports a client that is reserved for the platform
// or for this operator's own credentials.
func (r *HankoServiceAccountReconciler) protectedClientConflict(sa *hankoshv1alpha1.HankoServiceAccount, kc *keycloak.Client, clientID string) string {
	if isStaticallyProtectedServiceAccountClient(clientID) {
		return fmt.Sprintf("client %q is a built-in Keycloak client and cannot be governed by HankoServiceAccount", sa.Spec.ClientID)
	}
	if isProtectedControlPlaneClient(r.ProtectedRealm, r.ProtectedClientIDs, sa.Spec.RealmRef, clientID) {
		return fmt.Sprintf("client %q is authorized in fleet authority realm %q and cannot be governed by HankoServiceAccount", sa.Spec.ClientID, sa.Spec.RealmRef)
	}
	if kc != nil {
		credentialClientID := strings.TrimSpace(kc.CredentialClientID())
		if credentialClientID != "" && clientID == credentialClientID {
			return fmt.Sprintf("client %q authorizes this operator and cannot be governed by HankoServiceAccount", sa.Spec.ClientID)
		}
	}
	return ""
}

func (r *HankoServiceAccountReconciler) serviceAccountOwnershipCandidates(ctx context.Context, sa *hankoshv1alpha1.HankoServiceAccount, clientID string) ([]clientOwnershipCandidate, error) {
	reader := client.Reader(r.Client)
	if r.OwnershipReader != nil {
		reader = r.OwnershipReader
	}
	candidates := []clientOwnershipCandidate{newClientOwnershipCandidate("HankoServiceAccount", sa)}
	var accounts hankoshv1alpha1.HankoServiceAccountList
	if err := reader.List(ctx, &accounts, ownershipCandidatesInRealm(sa.Namespace, sa.Spec.RealmRef)); err != nil {
		return nil, fmt.Errorf("list HankoServiceAccount ownership candidates: %w", err)
	}
	for i := range accounts.Items {
		account := &accounts.Items[i]
		if account.Name == sa.Name || effectiveServiceAccountMode(account) == ModeObserve || !sameClientIdentity(account.Spec.RealmRef, account.Spec.ClientID, sa.Spec.RealmRef, clientID) {
			continue
		}
		candidates = append(candidates, newClientOwnershipCandidate("HankoServiceAccount", account))
	}

	var applications hankoshv1alpha1.HankoApplicationList
	if err := reader.List(ctx, &applications, ownershipCandidatesInRealm(sa.Namespace, sa.Spec.RealmRef)); err != nil {
		return nil, fmt.Errorf("list HankoApplication ownership candidates: %w", err)
	}
	for i := range applications.Items {
		application := &applications.Items[i]
		if effectiveMode(application) == ModeManage && sameClientIdentity(application.Spec.RealmRef, application.Spec.ClientID, sa.Spec.RealmRef, clientID) {
			candidates = append(candidates, newClientOwnershipCandidate("HankoApplication", application))
		}
	}

	return candidates, nil
}

func isStaticallyProtectedServiceAccountClient(clientID string) bool {
	clientID = strings.TrimSpace(clientID)
	return keycloakInternalClients[clientID]
}

func (r *HankoServiceAccountReconciler) recordServiceAccountOwnershipConflict(ctx context.Context, sa *hankoshv1alpha1.HankoServiceAccount, message string) (ctrl.Result, error) {
	patch := client.MergeFrom(sa.DeepCopy())
	sa.Status.ObservedGeneration = sa.Generation
	sa.Status.Phase = "Error"
	setCondition(&sa.Status.Conditions, "Synced", metav1.ConditionFalse, "OwnershipConflict", message)
	if err := r.Status().Patch(ctx, sa, patch); err != nil {
		return ctrl.Result{}, err
	}
	log.FromContext(ctx).Info("service-account ownership conflict detected; skipping all Keycloak calls", "clientID", sa.Spec.ClientID)
	return ctrl.Result{RequeueAfter: requeueWithJitter()}, nil
}

func (r *HankoServiceAccountReconciler) releaseConflictingServiceAccount(ctx context.Context, sa *hankoshv1alpha1.HankoServiceAccount, message string) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(sa, saFinalizerName) {
		return ctrl.Result{}, nil
	}
	controllerutil.RemoveFinalizer(sa, saFinalizerName)
	if err := r.Update(ctx, sa); err != nil {
		return ctrl.Result{}, fmt.Errorf("remove conflicting service-account finalizer: %w", err)
	}
	log.FromContext(ctx).Info("released conflicting service account without deleting Keycloak client", "clientID", sa.Spec.ClientID, "reason", message)
	return ctrl.Result{}, nil
}

func (r *HankoServiceAccountReconciler) reconcileServiceAccountDeletion(ctx context.Context, sa *hankoshv1alpha1.HankoServiceAccount, kc *keycloak.Client, observe bool) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(sa, saFinalizerName) {
		return ctrl.Result{}, nil
	}
	reader := r.OwnershipReader
	if reader == nil {
		reader = r.APIReader
	}
	if reader == nil {
		reader = r.Client
	}
	if !acquisitionCurrentTarget(ctx, reader, sa, true) {
		return ctrl.Result{RequeueAfter: requeueImmediately}, nil
	}
	if !observe {
		var handled bool
		var result ctrl.Result
		var err error
		if observe, handled, result, err = r.resolveDeletionObserve(ctx, sa, kc); handled {
			return result, err
		}
	}
	logger := log.FromContext(ctx)
	if observe {
		logger.Info("Observe mode: dropping legacy finalizer without deleting M2M client", "clientID", sa.Spec.ClientID)
	} else {
		if !acquisitionCurrentTarget(ctx, reader, sa, true) {
			return ctrl.Result{RequeueAfter: requeueImmediately}, nil
		}
		if err := kc.DeleteServiceAccountIfOwned(ctx, sa.Spec.RealmRef, sa.Spec.ClientID, string(sa.UID)); err != nil {
			return ctrl.Result{RequeueAfter: requeueOnError}, fmt.Errorf("delete M2M client %q: %w", sa.Spec.ClientID, err)
		}
	}
	controllerutil.RemoveFinalizer(sa, saFinalizerName)
	if err := r.Update(ctx, sa); err != nil {
		return ctrl.Result{}, fmt.Errorf("remove SA finalizer: %w", err)
	}
	logger.Info("service account finalizer removed", "clientID", sa.Spec.ClientID, "observe", observe)
	return ctrl.Result{}, nil
}

// resolveDeletionObserve decides whether deletion must leave the native client
// in place because the account does not own it or it was adopted without an
// explicit cleanup approval.
func (r *HankoServiceAccountReconciler) resolveDeletionObserve(ctx context.Context, sa *hankoshv1alpha1.HankoServiceAccount, kc *keycloak.Client) (bool, bool, ctrl.Result, error) {
	current, err := kc.GetApplication(ctx, sa.Spec.RealmRef, sa.Spec.ClientID)
	if err != nil {
		return false, true, ctrl.Result{}, err
	}
	receipt := false
	if current != nil {
		_, receipt = current.Attributes["hanko.sh/adoption-receipt"]
	}
	observe := !keycloak.ServiceAccountOwned(current, string(sa.UID))
	if receipt && !observe {
		if !explicitLeafManage(sa) {
			return true, false, ctrl.Result{}, nil
		}
		if err := kc.CheckAdoptedClientCleanup(ctx, sa.Spec.RealmRef, sa.Spec.ClientID, "HankoServiceAccount", string(sa.UID)); err != nil {
			result, err := adoptedCleanupConflict(ctx, r.Client, sa)
			return false, true, result, err
		}
	}
	return observe, false, ctrl.Result{}, nil
}

func (r *HankoServiceAccountReconciler) prepareServiceAccountObserve(ctx context.Context, sa *hankoshv1alpha1.HankoServiceAccount, kc *keycloak.Client) (ctrl.Result, error) {
	if controllerutil.ContainsFinalizer(sa, saFinalizerName) {
		controllerutil.RemoveFinalizer(sa, saFinalizerName)
		if err := r.Update(ctx, sa); err != nil {
			return ctrl.Result{}, fmt.Errorf("remove imported service account finalizer: %w", err)
		}
		return ctrl.Result{RequeueAfter: requeueImmediately}, nil
	}
	return r.reconcileServiceAccountObserve(ctx, sa, kc, client.MergeFrom(sa.DeepCopy()))
}

func (r *HankoServiceAccountReconciler) reconcileManagedServiceAccount(ctx context.Context, sa *hankoshv1alpha1.HankoServiceAccount, kc *keycloak.Client) (ctrl.Result, error) {
	patch := client.MergeFrom(sa.DeepCopy())
	sa.Status.ObservedGeneration = sa.Generation
	// Fail closed before any provider call, including an otherwise harmless
	// client drift correction, when a token mapper is invalid.
	if invalidClaims, err := preflightTokenClaims(sa.Namespace, sa.Name, sa.Generation, sa.Spec.TokenClaims, sa.Status.ManagedTokenClaims); err != nil {
		sa.Status.Phase = "Error"
		sa.Status.ManagedTokenClaims = invalidClaims
		setCondition(&sa.Status.Conditions, "Mappings", metav1.ConditionFalse, "Invalid", err.Error())
		_ = r.Status().Patch(ctx, sa, patch)
		return ctrl.Result{RequeueAfter: requeueOnError}, fmt.Errorf("validate M2M token claims for %q: %w", sa.Spec.ClientID, err)
	}
	if err := kc.ValidateServiceAccountScopes(ctx, sa.Spec.RealmRef, sa.Spec.Scopes); err != nil {
		setCondition(&sa.Status.Conditions, "Synced", metav1.ConditionFalse, "OAuthScopesUnresolved", "declared OAuth client scopes must resolve before reconciliation")
		return ctrl.Result{RequeueAfter: requeueOnError}, r.serviceAccountStatusError(ctx, sa, patch, "OAuthScopesUnresolved", err)
	}
	now := metav1.Now()
	rotationPolicy, err := effectiveSecretRotationPolicy(ctx, r.Client, sa.Namespace, sa.Spec.RealmRef, sa.Spec.SecretRotationPolicy)
	if err != nil {
		return ctrl.Result{RequeueAfter: requeueOnError}, fmt.Errorf("resolve service-account secret rotation policy: %w", err)
	}

	if err := r.ensureServiceAccountClient(ctx, sa, kc, rotationPolicy, &now, patch); err != nil {
		return ctrl.Result{RequeueAfter: requeueOnError}, err
	}

	owner := tokenClaimOwner{kind: "HankoServiceAccount", uid: string(sa.UID), validate: func(ctx context.Context) error { return r.validateServiceAccountExecution(ctx, sa, kc, true) }, namespace: sa.Namespace, name: sa.Name, generation: sa.Generation, realm: sa.Spec.RealmRef, clientID: sa.Spec.ClientID}
	managedClaims, err := reconcileClientTokenClaims(ctx, kc, owner, sa.Spec.TokenClaims, sa.Status.ManagedTokenClaims)
	sa.Status.ManagedTokenClaims = managedClaims
	if err != nil {
		sa.Status.Phase = "Error"
		setCondition(&sa.Status.Conditions, "Mappings", metav1.ConditionFalse, "MappingError", err.Error())
		_ = r.Status().Patch(ctx, sa, patch)
		return ctrl.Result{RequeueAfter: requeueOnError}, fmt.Errorf("reconcile M2M token claims for %q: %w", sa.Spec.ClientID, err)
	}
	setCondition(&sa.Status.Conditions, "Mappings", metav1.ConditionTrue, "Synced",
		fmt.Sprintf("%d token claim(s) reconciled", len(sa.Spec.TokenClaims)))

	// ── Secret rotation ────────────────────────────────────────────────────────
	if err := r.maybeRotate(ctx, sa, rotationPolicy, &now, kc); err != nil {
		sa.Status.Phase = "Error"
		setCondition(&sa.Status.Conditions, "SecretRotation", metav1.ConditionFalse, secretFailureReason(err, "RotationFailed"), err.Error())
		_ = r.Status().Patch(ctx, sa, patch)
		return ctrl.Result{RequeueAfter: requeueOnError}, err
	}

	sa.Status.Phase = "Ready"
	sa.Status.LastReconciled = &now
	setCondition(&sa.Status.Conditions, "Synced", metav1.ConditionTrue, "Reconciled", "M2M client present in Keycloak")

	if err := r.Status().Patch(ctx, sa, patch); err != nil {
		return ctrl.Result{}, err
	}
	log.FromContext(ctx).Info("HankoServiceAccount synced", "clientID", sa.Spec.ClientID)
	return ctrl.Result{RequeueAfter: requeueWithJitter()}, nil
}

func (r *HankoServiceAccountReconciler) ensureServiceAccountClient(ctx context.Context, sa *hankoshv1alpha1.HankoServiceAccount, kc *keycloak.Client, rotationPolicy *hankoshv1alpha1.SecretRotationPolicy, now *metav1.Time, patch client.Patch) error {
	found, err := kc.ClientExists(ctx, sa.Spec.RealmRef, sa.Spec.ClientID)
	if err != nil {
		return r.serviceAccountStatusError(ctx, sa, patch, "KeycloakError", fmt.Errorf("check M2M client existence: %w", err))
	}
	if !found {
		return r.createServiceAccountClient(ctx, sa, kc, rotationPolicy, now, patch)
	}
	if err := r.validateServiceAccountExecution(ctx, sa, kc, true); err != nil {
		return r.serviceAccountStatusError(ctx, sa, patch, "AdoptionApprovalRequired", err)
	}
	if sa.Spec.Attributes != nil {
		if err := kc.SyncServiceAccountAttributesIfOwned(ctx, sa.Spec.RealmRef, sa.Spec.ClientID, string(sa.UID), sa.Spec.Attributes); err != nil {
			return r.serviceAccountStatusError(ctx, sa, patch, "UpdateFailed", fmt.Errorf("update M2M client attributes %q: %w", sa.Spec.ClientID, err))
		}
	}
	if err := r.reconcileServiceAccountScopeAttachments(ctx, sa, kc, patch); err != nil {
		return err
	}
	if err := r.ensureSASecret(ctx, sa, kc); err != nil {
		return r.serviceAccountStatusError(ctx, sa, patch, secretFailureReason(err, "SecretDrift"), err)
	}
	return nil
}

func (r *HankoServiceAccountReconciler) createServiceAccountClient(ctx context.Context, sa *hankoshv1alpha1.HankoServiceAccount, kc *keycloak.Client, rotationPolicy *hankoshv1alpha1.SecretRotationPolicy, now *metav1.Time, patch client.Patch) error {
	if err := r.validateServiceAccountExecution(ctx, sa, kc, false); err != nil {
		return err
	}
	secret, err := kc.CreateApp(ctx, sa.Spec.RealmRef, keycloak.CreateAppSpec{ClientID: sa.Spec.ClientID, Name: sa.Spec.ClientID, Type: "m2m", Attributes: sa.Spec.Attributes, ServiceAccountOwnerUID: string(sa.UID)})
	if err != nil {
		return r.serviceAccountStatusError(ctx, sa, patch, "CreateFailed", fmt.Errorf("create M2M client %q: %w", sa.Spec.ClientID, err))
	}
	// Do not expose a usable credential until the declared native grant set is
	// confirmed. Recovery of an accepted create follows the same gate above.
	if err := r.reconcileServiceAccountScopeAttachments(ctx, sa, kc, patch); err != nil {
		return err
	}
	if err := r.upsertSASecret(ctx, sa, secret); err != nil {
		return r.serviceAccountStatusError(ctx, sa, patch, secretFailureReason(err, "SecretWriteFailed"), err)
	}
	setServiceAccountSecretStatus(sa, now)
	setServiceAccountNextRotation(sa, rotationPolicy)
	log.FromContext(ctx).Info("M2M client created", "clientID", sa.Spec.ClientID)
	return nil
}

func (r *HankoServiceAccountReconciler) reconcileServiceAccountScopeAttachments(ctx context.Context, sa *hankoshv1alpha1.HankoServiceAccount, kc *keycloak.Client, patch client.Patch) error {
	verify := func(ctx context.Context) error { return r.validateServiceAccountExecution(ctx, sa, kc, true) }
	if err := kc.ReconcileServiceAccountScopes(ctx, sa.Spec.RealmRef, sa.Spec.ClientID, string(sa.UID), sa.Spec.Scopes, verify); err != nil {
		setCondition(&sa.Status.Conditions, "Synced", metav1.ConditionFalse, "OAuthScopesUnconfirmed", "OAuth client scope attachments require current read-back")
		return r.serviceAccountStatusError(ctx, sa, patch, "OAuthScopesUnconfirmed", err)
	}
	return nil
}

func (r *HankoServiceAccountReconciler) serviceAccountStatusError(ctx context.Context, sa *hankoshv1alpha1.HankoServiceAccount, patch client.Patch, reason string, err error) error {
	sa.Status.Phase = "Error"
	setCondition(&sa.Status.Conditions, "Synced", metav1.ConditionFalse, reason, err.Error())
	_ = r.Status().Patch(ctx, sa, patch)
	return err
}

func setServiceAccountSecretStatus(sa *hankoshv1alpha1.HankoServiceAccount, rotatedAt *metav1.Time) {
	sa.Status.SecretRef = &hankoshv1alpha1.SecretReference{SecretRef: corev1.SecretKeySelector{
		LocalObjectReference: corev1.LocalObjectReference{Name: saSecretName(sa.Spec.ClientID)}, Key: "client_secret",
	}}
	sa.Status.LastRotated = rotatedAt
}

func setServiceAccountNextRotation(sa *hankoshv1alpha1.HankoServiceAccount, policy *hankoshv1alpha1.SecretRotationPolicy) {
	if policy == nil || !policy.Enabled || policy.IntervalDays <= 0 || sa.Status.LastRotated == nil {
		sa.Status.NextRotation = nil
		return
	}
	next := metav1.NewTime(sa.Status.LastRotated.AddDate(0, 0, policy.IntervalDays))
	sa.Status.NextRotation = &next
}

// reconcileServiceAccountObserve reports presence only. In particular, it does
// not recover the Keycloak client secret into Kubernetes.
func (r *HankoServiceAccountReconciler) reconcileServiceAccountObserve(ctx context.Context, sa *hankoshv1alpha1.HankoServiceAccount, kc *keycloak.Client, patch client.Patch) (ctrl.Result, error) {
	sa.Status.AdoptionCandidate = refreshTargetCandidate(ctx, r.Client, r.APIReader, sa)
	sa.Status.ObservedGeneration = sa.Generation
	found, err := kc.ClientExists(ctx, sa.Spec.RealmRef, sa.Spec.ClientID)
	if err != nil {
		sa.Status.Phase = "Error"
		setCondition(&sa.Status.Conditions, "Synced", metav1.ConditionFalse, "KeycloakError", err.Error())
		_ = r.Status().Patch(ctx, sa, patch)
		return ctrl.Result{RequeueAfter: requeueOnError}, fmt.Errorf("observe: check M2M client existence: %w", err)
	}

	if !found {
		sa.Status.Phase = "Error"
		setCondition(&sa.Status.Conditions, "Synced", metav1.ConditionFalse, "NotFound",
			"observed M2M client does not exist in Keycloak")
		if err := r.Status().Patch(ctx, sa, patch); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: requeueWithJitter()}, nil
	}

	now := metav1.Now()
	sa.Status.Phase = "Ready"
	sa.Status.SecretRef = nil
	// Observe publishes no credential reference or scheduled rotation, but the
	// previous rotation checkpoint must survive a later explicit Manage resume.
	sa.Status.NextRotation = nil
	sa.Status.ManagedTokenClaims = nil
	sa.Status.LastReconciled = &now
	setCondition(&sa.Status.Conditions, "Mappings", metav1.ConditionUnknown, "Unmanaged",
		"service-account token claims are not managed in Observe mode")
	setCondition(&sa.Status.Conditions, "Synced", metav1.ConditionTrue, "Observed",
		"M2M client observed in Keycloak — imported service accounts are read-only")
	if err := r.Status().Patch(ctx, sa, patch); err != nil {
		return ctrl.Result{}, err
	}
	log.FromContext(ctx).Info("HankoServiceAccount observed", "clientID", sa.Spec.ClientID)
	return ctrl.Result{RequeueAfter: requeueWithJitter()}, nil
}

// ensureSASecret verifies the K8s Secret exists and recovers it from Keycloak if deleted.
func (r *HankoServiceAccountReconciler) ensureSASecret(ctx context.Context, sa *hankoshv1alpha1.HankoServiceAccount, kc *keycloak.Client) error {
	var s corev1.Secret
	err := r.Get(ctx, types.NamespacedName{Name: saSecretName(sa.Spec.ClientID), Namespace: sa.Namespace}, &s)
	if err == nil {
		// Reconstruct the reference after status loss without reading or rotating
		// the provider credential. Execution ownership was already verified.
		setServiceAccountSecretStatus(sa, sa.Status.LastRotated)
		return nil
	}
	if client.IgnoreNotFound(err) != nil {
		return secretAccessError("read", types.NamespacedName{Name: saSecretName(sa.Spec.ClientID), Namespace: sa.Namespace}, err)
	}
	// Secret missing — fetch current value from Keycloak without rotating.
	if err := r.validateServiceAccountExecution(ctx, sa, kc, true); err != nil {
		return err
	}
	current, fetchErr := kc.GetServiceAccountSecretIfOwned(ctx, sa.Spec.RealmRef, sa.Spec.ClientID, string(sa.UID))
	if fetchErr != nil {
		return fmt.Errorf("recover secret for %q: %w", sa.Spec.ClientID, fetchErr)
	}
	if upsertErr := r.upsertSASecret(ctx, sa, current); upsertErr != nil {
		return upsertErr
	}
	sa.Status.SecretRef = &hankoshv1alpha1.SecretReference{
		SecretRef: corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: saSecretName(sa.Spec.ClientID)},
			Key:                  "client_secret",
		},
	}
	return nil
}

// maybeRotate rotates the client secret if the rotation policy demands it.
func (r *HankoServiceAccountReconciler) maybeRotate(ctx context.Context, sa *hankoshv1alpha1.HankoServiceAccount, p *hankoshv1alpha1.SecretRotationPolicy, now *metav1.Time, kc *keycloak.Client) error {
	return r.durableServiceAccountRotation(ctx, sa, p, now, kc)
}

func serviceAccountRotationDue(sa *hankoshv1alpha1.HankoServiceAccount, policy *hankoshv1alpha1.SecretRotationPolicy, now *metav1.Time) bool {
	if policy.ForceRotateAt != nil && !policy.ForceRotateAt.IsZero() && now.After(policy.ForceRotateAt.Time) &&
		(sa.Status.LastRotated == nil || sa.Status.LastRotated.Before(policy.ForceRotateAt)) {
		return true
	}
	if policy.IntervalDays <= 0 {
		return false
	}
	if sa.Status.LastRotated == nil {
		return true
	}
	return now.After(sa.Status.LastRotated.AddDate(0, 0, policy.IntervalDays))
}

func (r *HankoServiceAccountReconciler) upsertSASecret(ctx context.Context, sa *hankoshv1alpha1.HankoServiceAccount, secret string) error {
	name := saSecretName(sa.Spec.ClientID)
	s := &corev1.Secret{}
	err := r.Get(ctx, types.NamespacedName{Name: name, Namespace: sa.Namespace}, s)
	if client.IgnoreNotFound(err) != nil {
		return secretAccessError("read", types.NamespacedName{Name: name, Namespace: sa.Namespace}, err)
	}
	if err != nil {
		s = &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      name,
				Namespace: sa.Namespace,
				Labels:    map[string]string{"app.kubernetes.io/managed-by": "hanko-operator"},
			},
			Data: map[string][]byte{"client_secret": []byte(secret)},
		}
		if err := controllerutil.SetControllerReference(sa, s, r.Scheme); err != nil {
			return fmt.Errorf("set owner reference on SA secret: %w", err)
		}
		return secretWriteError("create", s, r.Create(ctx, s))
	}
	if !metav1.IsControlledBy(s, sa) || !s.DeletionTimestamp.IsZero() {
		return keycloak.ErrApplicationPrecondition
	}
	p := client.MergeFrom(s.DeepCopy())
	if s.Data == nil {
		s.Data = map[string][]byte{}
	}
	s.Data["client_secret"] = []byte(secret)
	s.StringData = nil
	return secretWriteError("update", s, r.Patch(ctx, s, p))
}

func saSecretName(clientID string) string { return credentialname.ServiceAccount(clientID) }

func (r *HankoServiceAccountReconciler) requestsForApplicationOwnership(ctx context.Context, obj client.Object) []reconcile.Request {
	application, ok := obj.(*hankoshv1alpha1.HankoApplication)
	if !ok {
		return nil
	}
	var accounts hankoshv1alpha1.HankoServiceAccountList
	if err := r.List(ctx, &accounts, client.InNamespace(application.Namespace)); err != nil {
		return nil
	}
	requests := make([]reconcile.Request, 0)
	for i := range accounts.Items {
		account := &accounts.Items[i]
		if account.Spec.RealmRef == application.Spec.RealmRef && strings.TrimSpace(account.Spec.ClientID) == strings.TrimSpace(application.Spec.ClientID) {
			requests = append(requests, reconcile.Request{NamespacedName: types.NamespacedName{Name: account.Name, Namespace: account.Namespace}})
		}
	}
	return requests
}

func (r *HankoServiceAccountReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.APIReader == nil {
		r.APIReader = mgr.GetAPIReader()
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&hankoshv1alpha1.HankoServiceAccount{}, builder.WithPredicates(generationOrReconcileRequestChanged())).
		Watches(&hankoshv1alpha1.HankoWorkloadTrust{}, handler.EnqueueRequestsFromMapFunc(r.requestsForWorkloadBinding)).
		Watches(&hankoshv1alpha1.HankoKeycloakInstance{}, handler.EnqueueRequestsFromMapFunc(r.requestsForWorkloadBinding)).
		Watches(&hankoshv1alpha1.HankoApplication{}, handler.EnqueueRequestsFromMapFunc(r.requestsForApplicationOwnership)).
		Watches(&hankoshv1alpha1.HankoRealm{}, handler.EnqueueRequestsFromMapFunc(
			func(ctx context.Context, obj client.Object) []reconcile.Request {
				realm, ok := obj.(*hankoshv1alpha1.HankoRealm)
				if !ok {
					return nil
				}
				var accounts hankoshv1alpha1.HankoServiceAccountList
				if err := r.List(ctx, &accounts, client.InNamespace(realm.Namespace)); err != nil {
					return nil
				}
				requests := make([]reconcile.Request, 0)
				for i := range accounts.Items {
					if accounts.Items[i].Spec.RealmRef == realm.Name && (accounts.Items[i].Spec.SecretRotationPolicy == nil || workloadbinding.KubernetesMode(&accounts.Items[i])) {
						requests = append(requests, reconcile.Request{NamespacedName: types.NamespacedName{Name: accounts.Items[i].Name, Namespace: accounts.Items[i].Namespace}})
					}
				}
				return requests
			},
		), builder.WithPredicates(generationOrReconcileRequestChanged())).
		Complete(observeReconciler("HankoServiceAccount", r))
}
