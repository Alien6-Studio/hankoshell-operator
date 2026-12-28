package observability

import (
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
)

// EventMessages is copied for documentation/qualification without exposing the
// authoritative catalog to mutation. Messages never include caller arguments.
func EventMessages() map[string]string {
	result := make(map[string]string, len(eventMessages))
	for reason, message := range eventMessages {
		result[reason] = message
	}
	return result
}

const (
	tenantRefusedMessage = "Tenant reconciliation refused; inspect condition reason"
	fleetRefusedMessage  = "Fleet reconciliation refused; inspect condition reason"
)

var eventMessages = map[string]string{
	"TenantClientUnavailable": tenantRefusedMessage,

	"DecommissionExpired":          "Tenant decommission expired; inspect condition reason",
	"AgentUpdateFailed":            tenantRefusedMessage,
	"AgentUpdateUnsupported":       tenantRefusedMessage,
	"BundleFetchFailed":            tenantRefusedMessage,
	"BundleSignatureInvalid":       tenantRefusedMessage,
	"DecommissionBlocked":          tenantRefusedMessage,
	"DecommissionFailed":           tenantRefusedMessage,
	"DecommissionUnsupported":      tenantRefusedMessage,
	"EnterpriseCredentialInvalid":  tenantRefusedMessage,
	"EnterpriseTransportRequired":  tenantRefusedMessage,
	"HubCredentialRotationFailed":  tenantRefusedMessage,
	"HubCredentialsInvalid":        tenantRefusedMessage,
	"HubEnrollFailed":              tenantRefusedMessage,
	"HubIdentityMismatch":          tenantRefusedMessage,
	"HubIdentityRecoveryRequired":  tenantRefusedMessage,
	"HubTenantIDMismatch":          tenantRefusedMessage,
	"HubTenantIDUnknown":           tenantRefusedMessage,
	"HubTokenMissing":              tenantRefusedMessage,
	"MeshPolicyFetchFailed":        tenantRefusedMessage,
	"MeshPolicyProjectionFailed":   tenantRefusedMessage,
	"MeshPolicyStatusReportFailed": tenantRefusedMessage,
	"MeshRegistrationInvalid":      tenantRefusedMessage,

	"FleetPlanApplied":                    "Fleet signed plan applied",
	"FleetPlanCurrent":                    "Fleet signed plan is current",
	"FleetPlanDisconnected":               "Fleet plan disconnected; inspect condition reason",
	"FleetPlanPartial":                    "Fleet signed plan partially applied; inspect condition reason",
	"BundleTenantConflict":                "Tenant bundle ownership conflict requires administrator review",
	"FleetAuthorityChanged":               fleetRefusedMessage,
	"FleetCacheInvalid":                   fleetRefusedMessage,
	"FleetCacheTooLarge":                  fleetRefusedMessage,
	"FleetCacheWriteFailed":               fleetRefusedMessage,
	"FleetCapabilitiesUnsupported":        fleetRefusedMessage,
	"FleetCapabilityInventoryUnavailable": fleetRefusedMessage,
	"FleetCapabilityRefused":              fleetRefusedMessage,
	"FleetCapabilityUnsupported":          fleetRefusedMessage,
	"FleetCheckpointInvalid":              fleetRefusedMessage,
	"FleetClockRegression":                fleetRefusedMessage,
	"FleetCommandUnapproved":              fleetRefusedMessage,
	"FleetContentAuthorityInvalid":        fleetRefusedMessage,
	"FleetContentInvalid":                 fleetRefusedMessage,
	"FleetDependencyRefused":              fleetRefusedMessage,
	"FleetEnvelopeInvalid":                fleetRefusedMessage,
	"FleetExpiryCheckpointFailed":         fleetRefusedMessage,
	"FleetHubEndpointUnapproved":          fleetRefusedMessage,
	"FleetHubStatusUnavailable":           fleetRefusedMessage,
	"FleetIssuerAuthorityMismatch":        fleetRefusedMessage,
	"FleetKeyExpired":                     fleetRefusedMessage,
	"FleetKeyUnapproved":                  fleetRefusedMessage,
	"FleetLegacyDowngrade":                fleetRefusedMessage,
	"FleetOperatorVersionInvalid":         fleetRefusedMessage,
	"FleetOperatorVersionUnsupported":     fleetRefusedMessage,
	"FleetPayloadInvalid":                 fleetRefusedMessage,
	"FleetPermissionDenied":               fleetRefusedMessage,
	"FleetPermissionEvidenceExpired":      fleetRefusedMessage,
	"FleetPlanDowngrade":                  fleetRefusedMessage,
	"FleetPlanExpired":                    fleetRefusedMessage,
	"FleetPlanFailed":                     fleetRefusedMessage,
	"FleetPlanFetchFailed":                fleetRefusedMessage,
	"FleetPlanNotYetValid":                fleetRefusedMessage,
	"FleetProviderScopeUnknown":           fleetRefusedMessage,
	"FleetProviderVersionMismatch":        fleetRefusedMessage,
	"FleetRollbackReferenceInvalid":       fleetRefusedMessage,
	"FleetRolloutPaused":                  fleetRefusedMessage,
	"FleetRolloutPolicyInvalid":           fleetRefusedMessage,
	"FleetRolloutRefused":                 fleetRefusedMessage,
	"FleetSequenceConflict":               fleetRefusedMessage,
	"FleetSignatureInvalid":               fleetRefusedMessage,
	"FleetSourceInvalid":                  fleetRefusedMessage,
	"FleetTargetMismatch":                 fleetRefusedMessage,
	"FleetTrustChanged":                   fleetRefusedMessage,
	"FleetTrustInvalid":                   fleetRefusedMessage,
	"FleetTrustUnavailable":               fleetRefusedMessage,
	"FleetValidityInvalid":                fleetRefusedMessage,

	"ClientCreated":                   "Provider client created",
	"ProtectedRealm":                  "Protected realm requires administrator review",
	"ProtectedAuthorityRealm":         "Protected authority realm requires administrator review",
	"RealmDeleted":                    "Provider realm deleted",
	"RealmReleased":                   "Unowned provider realm released without deletion",
	"SessionsRevoked":                 "Provider sessions revoked",
	"ThemeInstalled":                  "Theme installation completed",
	"ThemeBuildSubmitted":             "Theme build submitted",
	"ThemeCleanupSkipped":             "Theme cleanup requires administrator review",
	"ThemeReconcileFailed":            "Theme reconciliation refused; inspect condition reason",
	"ServiceAccountCredentialRotated": "Service-account credential rotation completed",
	"TenantReconcileRefused":          tenantRefusedMessage,
	"ProjectionCleanupSkipped":        "External projection cleanup requires administrator review",
	"SecretProjectionNotCleared":      "Credential projection could not be cleared; inspect the target namespace and operator RBAC",
	"SecretProjectionReleased":        "Credential projection released by explicit administrator request",
	"ProtectedControlPlaneClient":     "Protected control-plane client requires administrator review",
	"SecretRotated":                   "Client credential rotation completed",
	"UnclassifiedEvent":               "Unclassified reconciliation event; inspect condition reason",
}

func EventReason(reason string) string {
	if _, ok := eventMessages[reason]; ok {
		return reason
	}
	return "UnclassifiedEvent"
}

// TenantRefusalReason preserves the bounded Fleet decision used by operators and
// installed qualification. Unknown reasons never become Event text or labels.
func TenantRefusalReason(reason string) string {
	if tenantEventReasons[reason] && EventReason(reason) == reason {
		return reason
	}
	return "TenantReconcileRefused"
}

type safeRecorder struct{ delegate events.EventRecorder }

// SafeRecorder freezes Event text, reasons and actions at the output boundary.
// InvolvedObject metadata stays standard Kubernetes metadata, never a metric label.
func SafeRecorder(delegate events.EventRecorder) events.EventRecorder {
	return &safeRecorder{delegate: delegate}
}

func (r *safeRecorder) Eventf(regarding, related runtime.Object, eventType, reason, action, _ string, _ ...any) {
	if r.delegate == nil {
		return
	}
	reason = EventReason(reason)
	if eventType != corev1.EventTypeNormal {
		eventType = corev1.EventTypeWarning
	}
	if action != "Finalize" {
		action = "Reconcile"
	}
	Default.Event(reason, eventType)
	r.delegate.Eventf(regarding, related, eventType, reason, action, "%s", eventMessages[reason])
}

// tenantEventReasons includes literal Tenant decisions and fixed Fleet outcomes.
var tenantEventReasons = map[string]bool{
	"TenantClientUnavailable": true,

	"DecommissionExpired":                 true,
	"AgentUpdateFailed":                   true,
	"AgentUpdateUnsupported":              true,
	"BundleFetchFailed":                   true,
	"BundleSignatureInvalid":              true,
	"BundleTenantConflict":                true,
	"DecommissionBlocked":                 true,
	"DecommissionFailed":                  true,
	"DecommissionUnsupported":             true,
	"EnterpriseCredentialInvalid":         true,
	"EnterpriseTransportRequired":         true,
	"FleetAuthorityChanged":               true,
	"FleetCacheInvalid":                   true,
	"FleetCacheTooLarge":                  true,
	"FleetCacheWriteFailed":               true,
	"FleetCapabilitiesUnsupported":        true,
	"FleetCapabilityInventoryUnavailable": true,
	"FleetCapabilityRefused":              true,
	"FleetCapabilityUnsupported":          true,
	"FleetCheckpointInvalid":              true,
	"FleetClockRegression":                true,
	"FleetCommandUnapproved":              true,
	"FleetContentAuthorityInvalid":        true,
	"FleetContentInvalid":                 true,
	"FleetDependencyRefused":              true,
	"FleetEnvelopeInvalid":                true,
	"FleetExpiryCheckpointFailed":         true,
	"FleetHubEndpointUnapproved":          true,
	"FleetHubStatusUnavailable":           true,
	"FleetIssuerAuthorityMismatch":        true,
	"FleetKeyExpired":                     true,
	"FleetKeyUnapproved":                  true,
	"FleetLegacyDowngrade":                true,
	"FleetOperatorVersionInvalid":         true,
	"FleetOperatorVersionUnsupported":     true,
	"FleetPayloadInvalid":                 true,
	"FleetPermissionDenied":               true,
	"FleetPermissionEvidenceExpired":      true,
	"FleetPlanApplied":                    true,
	"FleetPlanCurrent":                    true,
	"FleetPlanDisconnected":               true,
	"FleetPlanDowngrade":                  true,
	"FleetPlanExpired":                    true,
	"FleetPlanFailed":                     true,
	"FleetPlanFetchFailed":                true,
	"FleetPlanNotYetValid":                true,
	"FleetPlanPartial":                    true,
	"FleetProviderScopeUnknown":           true,
	"FleetProviderVersionMismatch":        true,
	"FleetRollbackReferenceInvalid":       true,
	"FleetRolloutPaused":                  true,
	"FleetRolloutPolicyInvalid":           true,
	"FleetRolloutRefused":                 true,
	"FleetSequenceConflict":               true,
	"FleetSignatureInvalid":               true,
	"FleetSourceInvalid":                  true,
	"FleetTargetMismatch":                 true,
	"FleetTrustChanged":                   true,
	"FleetTrustInvalid":                   true,
	"FleetTrustUnavailable":               true,
	"FleetValidityInvalid":                true,
	"HubCredentialRotationFailed":         true,
	"HubCredentialsInvalid":               true,
	"HubEnrollFailed":                     true,
	"HubIdentityMismatch":                 true,
	"HubIdentityRecoveryRequired":         true,
	"HubTenantIDMismatch":                 true,
	"HubTenantIDUnknown":                  true,
	"HubTokenMissing":                     true,
	"MeshPolicyFetchFailed":               true,
	"MeshPolicyProjectionFailed":          true,
	"MeshPolicyStatusReportFailed":        true,
	"MeshRegistrationInvalid":             true,
}
