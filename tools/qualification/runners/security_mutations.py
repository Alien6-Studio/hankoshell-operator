"""Prove targeted tests reject removed security protections in a disposable copy.

Run `make security-mutations`, or use --only NAME during local development.
Anchors are deliberately exact: source refactors require reviewing the mutation.
Only a failing, completed test counts as detection; build errors, timeouts,
panics, missing/skipped tests and failing baselines fail this gate.
"""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import time

INTERNAL_APPLICATIONS = "internal/applications"
INTERNAL_KEYCLOAK = "internal/keycloak"
INTERNAL_HUB_LEGACY_BUNDLE_GO = "internal/hub/legacy_bundle.go"
INTERNAL_HUB = "internal/hub"
INTERNAL_IMAGEVALIDATOR_APPROVAL_GO = "internal/imagevalidator/approval.go"
INTERNAL_IMAGEVALIDATOR = "internal/imagevalidator"
INTERNAL_CONTROLLER_LIFECYCLE_AUTHORITY_GO = "internal/controller/lifecycle_authority.go"
INTERNAL_CONTROLLER = "internal/controller"
INTERNAL_HUB_CLIENT_GO = "internal/hub/client.go"
INTERNAL_CONTROLLER_HANKOTENANT_BUNDLE_GO = "internal/controller/hankotenant_bundle.go"
INTERNAL_CONTROLLER_HANKOAPPLICATION_CREDENTIALS = "internal/controller/hankoapplication_credentials.go"
INTERNAL_CONTROLLER_HANKOAPPLICATION_CONTROLLER = "internal/controller/hankoapplication_controller.go"
INTERNAL_FLEETPLAN = "internal/fleetplan"
INTERNAL_FLEETPLAN_VERIFY_GO = "internal/fleetplan/verify.go"
INTERNAL_FLEETPLAN_ROLLOUT_GO = "internal/fleetplan/rollout.go"
INTERNAL_CONTROLLER_HANKOREALM_DELETION_GO = "internal/controller/hankorealm_deletion.go"
INTERNAL_CONTROLLER_HANKOKEYCLOAKINSTANCE_CONTRO = "internal/controller/hankokeycloakinstance_controller.go"
INTERNAL_CONTROLLER_MANAGED_INFRASTRUCTURE_GO = "internal/controller/managed_infrastructure.go"


ROOT = Path(__file__).resolve().parents[3]

OUTPUT_LIMIT = 2 * 1024**2
COMMAND_SECONDS = 120
COMPILATION_SECONDS = 300
# Cold compilation plus isolated controller rebuilds exceeded eight minutes in
# the mandatory CI gate. Keep per-command and per-test limits unchanged; allow
# the entire reviewed inventory to finish, including its unmutated baselines.
TOTAL_SECONDS = 900


def mutation(name, file, before, after, package, test):
    return {"name": name, "file": file, "before": before, "after": after, "test": test,
            "package": "github.com/Alien6-Studio/hankoshell-operator/" + package,
            "command": ["go", "test", "-json", "-race", "-count=1", "-timeout=45s",
                        "-run", "^" + test + "$", "./" + package]}


MUTATIONS = [
    mutation("application-cors-validation", "internal/applications/web_origins.go",
             'return origins == nil || ValidWebOrigins(*origins)', 'return true',
             INTERNAL_APPLICATIONS, "TestExplicitWebOriginsRejectCredentialAndWildcardPoliciesBeforeExecution"),
    mutation("application-cors-explicit-empty", "internal/applications/web_origins.go",
             'if origins == nil {', 'if origins == nil || len(*origins) == 0 {',
             INTERNAL_APPLICATIONS, "TestExplicitWebOriginsPreserveEmptyAndCanonicalReviewedSets"),
    *[mutation("settled-authorization-retire-" + kind.lower(), "internal/keycloak/authorization_reconcile.go",
               "len(owned." + kind + ") == len(settled.Observation." + kind + ")", "true",
               INTERNAL_KEYCLOAK, "TestSettledAuthorizationRetiresEachUnobservedOwnedCategory")
      for kind in ("Scopes", "Resources", "Policies", "Permissions")],
    mutation("bounded-actor-explicit-recovery-identity", "internal/keycloak/bounded_delegation_journal.go",
             'var stored boundedDelegationActorMarker', 'stored := marker',
             INTERNAL_KEYCLOAK, "TestBoundedActorRecoveryRequiresExplicitStoredIdentity"),
    mutation("runtime-cleanup-canonical-journal", "internal/applicationbinding/cleanup.go",
             'string(canonical) != value', 'false && string(canonical) != value',
             "internal/applicationbinding", "TestRuntimeCleanupRejectsAmbiguousJournalBeforeAnyOutputWrite"),
    mutation("runtime-cleanup-record-bound", "internal/applicationbinding/cleanup.go",
             'len(result) > MaxBindings', 'false && len(result) > MaxBindings',
             "internal/applicationbinding", "TestRuntimeCleanupJournalRetainsExactRecordAndByteBounds"),
    mutation("hub-control-json-ambiguity", INTERNAL_HUB_LEGACY_BUNDLE_GO,
             'len(data) <= maxHubControlResponseBytes && httpsecurity.ValidateJSON(data) == nil &&',
             'len(data) <= maxHubControlResponseBytes &&',
             INTERNAL_HUB, "TestControlResponsesRefuseAmbiguousJSONBeforeCommands"),
    mutation("image-policy-json-ambiguity", INTERNAL_IMAGEVALIDATOR_APPROVAL_GO,
             'len(data) > maxPolicyBytes || httpsecurity.ValidateJSON(data) != nil',
             'len(data) > maxPolicyBytes || false && httpsecurity.ValidateJSON(data) != nil',
             INTERNAL_IMAGEVALIDATOR, "TestImagePolicyRefusesAmbiguousPublisherApproval"),
    mutation("oidc-discovery-json-ambiguity", "internal/applications/metadata.go",
             'len(data) > maxProtocolDocument || httpsecurity.ValidateJSON(data) != nil',
             'len(data) > maxProtocolDocument || false && httpsecurity.ValidateJSON(data) != nil',
             INTERNAL_APPLICATIONS, "TestOIDCDiscoveryRefusesAmbiguousIdentity"),
    mutation("authorization-journal-json-ambiguity", "internal/keycloak/authorization_ownership.go",
             'httpsecurity.ValidateJSON([]byte(value)) != nil ||', 'false && httpsecurity.ValidateJSON([]byte(value)) != nil ||',
             INTERNAL_KEYCLOAK, "TestAuthorizationJournalRejectsAmbiguousIdentity"),
    mutation("lifecycle-independent-approval", INTERNAL_CONTROLLER_LIFECYCLE_AUTHORITY_GO,
             'if object.GetAnnotations()[lifecycleApprovalAnnotation] == expected {',
             'if true || object.GetAnnotations()[lifecycleApprovalAnnotation] == expected {',
             INTERNAL_CONTROLLER, "TestLifecycleGuardRequiresExactApprovalBeforeAnyEffect"),
    mutation("lifecycle-mutation-recheck", INTERNAL_CONTROLLER_LIFECYCLE_AUTHORITY_GO,
             'if !allowed || current.GetUID() != object.GetUID() || current.GetGeneration() != object.GetGeneration() || currentExpected != expected || !current.GetDeletionTimestamp().IsZero() {',
             'if false && (!allowed || current.GetUID() != object.GetUID() || current.GetGeneration() != object.GetGeneration() || currentExpected != expected || !current.GetDeletionTimestamp().IsZero()) {',
             INTERNAL_CONTROLLER, "TestLifecycleRevocationIsRecheckedAtTheInstanceMutation"),
    mutation("lifecycle-parent-revocation", INTERNAL_CONTROLLER_LIFECYCLE_AUTHORITY_GO,
             'parent.Annotations[lifecycleApprovalAnnotation] != lifecycleApprovalValue(&parent, operationIntentHash(&parent), string(instance.UID))',
             'false && parent.Annotations[lifecycleApprovalAnnotation] != lifecycleApprovalValue(&parent, operationIntentHash(&parent), string(instance.UID))',
             INTERNAL_CONTROLLER, "TestLifecycleSnapshotDelegationRequiresTheExactCurrentParentStep"),
    mutation("lifecycle-database-tenant", INTERNAL_CONTROLLER_LIFECYCLE_AUTHORITY_GO,
             '!sameTenantScope(operation, &secret)', 'false && !sameTenantScope(operation, &secret)',
             INTERNAL_CONTROLLER, "TestLifecycleDatabaseReferenceValidationIsBounded"),
    mutation("fleet-command-log-sanitization", "internal/controller/hankotenant_agent_update.go",
             'logger.Info("hub requested agent self-update", "tenant", tenant.Name)',
             'logger.Info("hub requested agent self-update", "tenant", tenant.Name, "version", command.Version)',
             INTERNAL_CONTROLLER, "TestFleetUnapprovedCommandFieldsNeverReachLogs"),
    mutation("fleet-all-route-redirect", INTERNAL_HUB_CLIENT_GO,
             'bounded.CheckRedirect = refuseHubRedirect\n\treturn &Client{',
             'bounded.CheckRedirect = nil\n\treturn &Client{',
             INTERNAL_HUB, "TestFleetAuthenticatedRoutesNeverFollowRedirects"),
    mutation("hub-enrollment-redirect", INTERNAL_HUB_CLIENT_GO,
             'bounded.CheckRedirect = refuseHubRedirect\n\tbody, err := json.Marshal(struct {',
             'bounded.CheckRedirect = nil\n\tbody, err := json.Marshal(struct {',
             INTERNAL_HUB, "TestLegacyHubRoutesRefuseRedirectsWithoutChangingCaller"),
    mutation("hub-error-body-redaction", INTERNAL_HUB_CLIENT_GO,
             'fmt.Errorf("hub enrollment returned HTTP %d", resp.StatusCode)',
             'fmt.Errorf("hub enrollment returned HTTP %d: %s", resp.StatusCode, respBody)',
             INTERNAL_HUB, "TestHubErrorsNeverPublishRemoteBodies"),
    mutation("legacy-bundle-stream-count", INTERNAL_HUB_LEGACY_BUNDLE_GO,
             'if *count >= maxLegacyBundleObjects {', 'if false && *count >= maxLegacyBundleObjects {',
             INTERNAL_HUB, "TestLegacyBundleAggregateLimitAndUnambiguousJSON"),
    mutation("legacy-bundle-json-ambiguity", INTERNAL_HUB_LEGACY_BUNDLE_GO,
             'if httpsecurity.ValidateJSON(body) != nil {', 'if false && httpsecurity.ValidateJSON(body) != nil {',
             INTERNAL_HUB, "TestLegacyBundleAggregateLimitAndUnambiguousJSON"),
    mutation("legacy-bundle-before-api", INTERNAL_CONTROLLER_HANKOTENANT_BUNDLE_GO,
             '> fleetplan.MaxObjects {', '> fleetplan.MaxObjects+1 {',
             INTERNAL_CONTROLLER, "TestLegacyBundleObjectBudgetPrecedesKubernetesIO"),
    mutation("application-canonical-owner", INTERNAL_CONTROLLER_HANKOAPPLICATION_CREDENTIALS,
             'owner.UID == app.UID', '(true || owner.UID == app.UID)',
             INTERNAL_CONTROLLER, "TestCanonicalCredentialRefusesForeignOwnershipBeforeProviderRead"),
    mutation("application-canonical-write-version", INTERNAL_CONTROLLER_HANKOAPPLICATION_CONTROLLER,
             'p := client.MergeFromWithOptions(s.DeepCopy(), client.MergeFromWithOptimisticLock{})',
             'p := client.MergeFrom(s.DeepCopy())',
             INTERNAL_CONTROLLER, "TestApplicationCredentialWritesRefuseConcurrentReplacementAndRevocation"),
    mutation("application-projection-write-version", INTERNAL_CONTROLLER_HANKOAPPLICATION_CONTROLLER,
             'patch := client.MergeFromWithOptions(projected.DeepCopy(), client.MergeFromWithOptimisticLock{})\n\tif projected.Annotations == nil {',
             'patch := client.MergeFrom(projected.DeepCopy())\n\tif projected.Annotations == nil {',
             INTERNAL_CONTROLLER, "TestApplicationCredentialWritesRefuseConcurrentReplacementAndRevocation"),
    mutation("application-projection-cleanup-version", INTERNAL_CONTROLLER_HANKOAPPLICATION_CONTROLLER,
             'patch := client.MergeFromWithOptions(projected.DeepCopy(), client.MergeFromWithOptimisticLock{})\n\tprojected.Data = map[string][]byte{}',
             'patch := client.MergeFrom(projected.DeepCopy())\n\tprojected.Data = map[string][]byte{}',
             INTERNAL_CONTROLLER, "TestApplicationCredentialWritesRefuseConcurrentReplacementAndRevocation"),
    mutation("application-canonical-readback-uid", INTERNAL_CONTROLLER_HANKOAPPLICATION_CREDENTIALS,
             'current.UID != written.UID || value == ""', 'false && current.UID != written.UID || value == ""',
             INTERNAL_CONTROLLER, "TestApplicationCredentialReadBackAndAuthorityFailuresStayPending"),
    mutation("application-projection-live-plan", INTERNAL_CONTROLLER_HANKOAPPLICATION_CREDENTIALS,
             'if guard != nil {', 'if false && guard != nil {',
             INTERNAL_CONTROLLER, "TestApplicationProjectionRechecksCompiledUIDBeforeWrite"),
    mutation("fleet-independent-decommission", "internal/fleetplan/authority.go",
             'return Refusal("FleetCommandUnapproved")', 'return nil',
             INTERNAL_FLEETPLAN, "TestFleetIndependentHubAndCommandApproval"),
    mutation("fleet-hub-destination", "internal/fleetplan/authority.go",
             '\treturn Refusal("FleetHubEndpointUnapproved")\n}\n\n// DecommissionIdentity',
             '\treturn nil\n}\n\n// DecommissionIdentity',
             INTERNAL_FLEETPLAN, "TestFleetIndependentHubAndCommandApproval"),
    mutation("fleet-provider-mutation-guard", "internal/keycloak/token_refresh.go",
             "if err := c.authorizeMutation(req); err != nil {",
             "if err := c.authorizeMutation(req); false && err != nil {",
             INTERNAL_KEYCLOAK, "TestMutationGuardRunsBeforeEveryProviderWrite"),
    mutation("fleet-cache-uid", "internal/controller/hankotenant_recovery.go",
             "string(cm.UID) != ref.UID", "false && string(cm.UID) != ref.UID",
             INTERNAL_CONTROLLER, "TestFleetProviderAuthorityFailsClosed"),
    mutation("fleet-rollback-content", "internal/fleetplan/recovery.go",
             "!reflect.DeepEqual(p.Content, old.Content)", "false && !reflect.DeepEqual(p.Content, old.Content)",
             INTERNAL_FLEETPLAN, "TestFleetReferencedRollback"),
    mutation("fleet-sticky-expiry", "internal/fleetplan/recovery.go",
             "if expired {", "if false && expired {",
             INTERNAL_FLEETPLAN, "TestFleetRecoveryClockAndStickyExpiry"),
    mutation("fleet-expiry", INTERNAL_FLEETPLAN_VERIFY_GO,
             "if !now.Before(p.ExpiresAt) {", "if false && !now.Before(p.ExpiresAt) {",
             INTERNAL_FLEETPLAN, "TestFleetPlanRejectsUnqualifiedAuthorityAndFreshness"),
    mutation("fleet-native-permission", INTERNAL_FLEETPLAN_ROLLOUT_GO,
             "if !s.Permissions[r] {", "if false && !s.Permissions[r] {",
             INTERNAL_FLEETPLAN, "TestFleetRolloutCapabilityPermissionAndMode"),
    mutation("fleet-atomic-refusal", INTERNAL_FLEETPLAN_ROLLOUT_GO,
             'mode == "all-or-refuse" || r.Refused == len(r.Objects)',
             'false || r.Refused == len(r.Objects)',
             INTERNAL_FLEETPLAN, "TestFleetRolloutCapabilityPermissionAndMode"),
    mutation("fleet-local-pause", INTERNAL_FLEETPLAN_ROLLOUT_GO,
             'return Refusal("FleetRolloutPaused")', 'return nil',
             INTERNAL_FLEETPLAN, "TestFleetRolloutSchemaVersionAndOverrides"),
    mutation("fleet-provider-version-scope", INTERNAL_FLEETPLAN_ROLLOUT_GO,
             'p.Target == target && p.Endpoint == endpoint', 'p.Target == target',
             INTERNAL_FLEETPLAN, "TestFleetRolloutSchemaVersionAndOverrides"),
    mutation("fleet-provider-client-binding", "internal/keycloak/fleet_permissions.go",
             'claims.Client != c.clientID', 'false && claims.Client != c.clientID',
             INTERNAL_KEYCLOAK, "TestFleetPermissionEvidenceComesFromProviderTLS"),
    mutation("fleet-signature", INTERNAL_FLEETPLAN_VERIFY_GO,
             "!ed25519.Verify(key, SigningInput(payload), signature)",
             "false && !ed25519.Verify(key, SigningInput(payload), signature)",
             INTERNAL_FLEETPLAN, "TestFleetPlanClosedDecodingAndSignature"),
    mutation("fleet-target", INTERNAL_FLEETPLAN_VERIFY_GO,
             "p.Target != target", "false && p.Target != target",
             INTERNAL_FLEETPLAN, "TestFleetPlanClosedDecodingAndSignature"),
    mutation("fleet-sequence", INTERNAL_FLEETPLAN_VERIFY_GO,
             "sequence < checkpoint.Sequence", "false && sequence < checkpoint.Sequence",
             INTERNAL_FLEETPLAN, "TestFleetDecodingAndCheckpointReasons"),
    mutation("fleet-sticky-signature-mode", "internal/controller/hankotenant_controller.go",
             'r.FleetTrustConfigMapName != "" || tenant.Status.FleetPlan != nil',
             'r.FleetTrustConfigMapName != ""',
             INTERNAL_CONTROLLER, "TestSignedFleetPlanControllerRecovery"),
    mutation("hub-hmac", INTERNAL_HUB_CLIENT_GO,
             "return hmac.Equal([]byte(expected), []byte(sb.Signature))",
             "return hmac.Equal([]byte(expected), []byte(expected))",
             INTERNAL_HUB, "TestBundleHMACRejectsTamperingAndOtherCredentials"),
    mutation("image-sha256", INTERNAL_IMAGEVALIDATOR_APPROVAL_GO,
             'return ok && digested.Digest().Algorithm().String() == "sha256"',
             'return ok && digested.Digest().Algorithm().String() != ""',
             INTERNAL_IMAGEVALIDATOR, "TestApprovalCannotAuthorizeMutableOrUnsupportedDigest"),
    mutation("image-keyless-identity", INTERNAL_IMAGEVALIDATOR_APPROVAL_GO,
             "approval.CertificateIdentity == releaseIdentityPrefix+approval.ReleaseVersion &&",
             'approval.CertificateIdentity != "" &&',
             INTERNAL_IMAGEVALIDATOR, "TestOperatorApprovalRejectsOtherWorkflowsAndAmbiguousTrust"),
    mutation("tls-peer-verification", "internal/httpsecurity/client.go",
             "transport.TLSClientConfig.InsecureSkipVerify = false",
             "transport.TLSClientConfig.InsecureSkipVerify = true",
             "internal/httpsecurity", "TestEnterpriseClientRejectsUntrustedPeersAndTLS12"),
    mutation("tls-minimum", "internal/httpsecurity/client.go",
             "transport.TLSClientConfig.MinVersion = tls.VersionTLS13",
             "transport.TLSClientConfig.MinVersion = tls.VersionTLS12",
             "internal/httpsecurity", "TestEnterpriseClientRejectsUntrustedPeersAndTLS12"),
    mutation("keycloak-redirect", "internal/keycloak/permissions.go",
             "func rejectKeycloakRedirect(*http.Request, []*http.Request) error {\n\treturn http.ErrUseLastResponse\n}",
             "func rejectKeycloakRedirect(*http.Request, []*http.Request) error {\n\treturn nil\n}",
             INTERNAL_KEYCLOAK, "TestPermissionGatewayDoesNotFollowRedirects"),
    mutation("realm-live-inventory", INTERNAL_CONTROLLER_HANKOREALM_DELETION_GO,
             "if r.APIReader != nil {\n\t\treturn r.APIReader\n\t}",
             "if false && r.APIReader != nil {\n\t\treturn r.APIReader\n\t}",
             INTERNAL_CONTROLLER, "TestRealmDeletionUsesLiveInventoryForEveryKind"),
    mutation("realm-complete-dependencies", INTERNAL_CONTROLLER_HANKOREALM_DELETION_GO,
             '"HankoIssuer", "HankoRole",', '"HankoIssuer",',
             INTERNAL_CONTROLLER, "TestRealmDeletionInventoryCoversEveryRealmReference"),
    mutation("realm-complete-pages", INTERNAL_CONTROLLER_HANKOREALM_DELETION_GO,
             "continuation = page.GetContinue()", 'continuation = ""',
             INTERNAL_CONTROLLER, "TestRealmDeletionInventoryRequiresEveryCompletePage"),
    mutation("realm-deletion-authority-recheck", "internal/controller/hankorealm_controller.go",
             "if err := r.verifyRealmDeletionAuthority(ctx, realm); err != nil {",
             "if err := error(nil); err != nil {",
             INTERNAL_CONTROLLER, "TestRealmDeletionRechecksAuthorityAfterProviderPreflight"),
    mutation("unowned-realm-deletion", "internal/controller/hankorealm_controller.go",
             '\tif observe {\n\t\tlog.FromContext(ctx).Info("Observe mode: dropping legacy finalizer without deleting Keycloak realm", "realm", realm.Name)',
             '\tif false && observe {\n\t\tlog.FromContext(ctx).Info("Observe mode: dropping legacy finalizer without deleting Keycloak realm", "realm", realm.Name)',
             INTERNAL_CONTROLLER, "TestImportedRealmDeletionDoesNotDeleteKeycloakRealm"),
    mutation("unowned-client-role-deletion", INTERNAL_CONTROLLER_HANKOAPPLICATION_CONTROLLER,
             "\t// Only reconcile deletions when the operator explicitly owns roles for this app.\n\tif len(app.Spec.Roles) == 0 {",
             "\t// Only reconcile deletions when the operator explicitly owns roles for this app.\n\tif false && len(app.Spec.Roles) == 0 {",
             INTERNAL_CONTROLLER, "TestApplicationWithoutDeclaredRolesPreservesProviderRoles"),
    mutation("bundle-tenant-namespace", INTERNAL_CONTROLLER_HANKOTENANT_BUNDLE_GO,
             "desired.SetNamespace(tenant.Namespace)",
             "desired.SetNamespace(desired.GetNamespace())",
             INTERNAL_CONTROLLER, "TestTenantBundleApplyPreservesExplicitValuesAndTenantBoundary"),
    mutation("bundle-live-tenant-ownership", INTERNAL_CONTROLLER_HANKOTENANT_BUNDLE_GO,
             'if current.GetLabels()[tenantScopeLabelKey] != tenant {',
             'if false && current.GetLabels()[tenantScopeLabelKey] != tenant {',
             INTERNAL_CONTROLLER, "TestTenantBundleUsesCurrentOwnershipForEveryKind"),
    mutation("bundle-forced-ownership", INTERNAL_CONTROLLER_HANKOTENANT_BUNDLE_GO,
             'client.ApplyConfigurationFromUnstructured(object.desired), client.FieldOwner(bundleFieldManager))',
             'client.ApplyConfigurationFromUnstructured(object.desired), client.FieldOwner(bundleFieldManager), client.ForceOwnership)',
             INTERNAL_CONTROLLER, "TestTenantBundleApplyPreservesExplicitValuesAndTenantBoundary"),
    mutation("bundle-write-version-precondition", INTERNAL_CONTROLLER_HANKOTENANT_BUNDLE_GO,
             'object.desired.SetResourceVersion(current.GetResourceVersion())',
             'object.desired.SetResourceVersion("")',
             INTERNAL_CONTROLLER, "TestTenantBundleApplyPreservesExplicitValuesAndTenantBoundary"),
    mutation("secret-cache-exclusion", "cmd/operator/main.go",
             "DisableFor: []client.Object{&corev1.Secret{}},",
             "DisableFor: []client.Object{},",
             "cmd/operator", "TestManagerOptionsConfineCacheAndLeaderElection"),
    mutation("snapshot-tenant-inventory", "internal/controller/hankosnapshot_controller.go",
             "r.snapshotReader().List(ctx, &realms, options...)",
             "r.snapshotReader().List(ctx, &realms, client.InNamespace(snapshot.Namespace))",
             INTERNAL_CONTROLLER, "TestSnapshotCaptureIsTenantScoped"),
    mutation("snapshot-stored-tenant-scope", "internal/controller/hankosnapshot_checkpoint.go",
             "!snapshotPayloadInScope(snapshot, raw)", "false",
             INTERNAL_CONTROLLER, "TestSnapshotRecoveryRejectsCrossScopeStoredCapture"),
    mutation("operation-child-tenant-presence", "internal/controller/hankooperation_checkpoint.go",
             "child.SetLabels(tenantScopeLabels(op))",
             'child.SetLabels(map[string]string{"hanko.sh/tenant": op.Labels["hanko.sh/tenant"]})',
             INTERNAL_CONTROLLER, "TestOperationSnapshotRetainsExactTenantScope"),
    mutation("operation-managed-provider-binding", "internal/controller/hankooperation_controller.go",
             'if instance.Spec.Mode == "managed" {', 'if false && instance.Spec.Mode == "managed" {',
             INTERNAL_CONTROLLER, "TestOperationProviderObservationBindsManagedRollout"),
    mutation("managed-probe-rollout-fence", INTERNAL_CONTROLLER_HANKOKEYCLOAKINSTANCE_CONTRO,
             'observation == nil || current == nil || *observation != *current',
             'observation == nil || current == nil',
             INTERNAL_CONTROLLER, "TestManagedProbeRequiresStableDeployment"),
    mutation("managed-infrastructure-owner", INTERNAL_CONTROLLER_MANAGED_INFRASTRUCTURE_GO,
             "if !managedInfrastructureOwned(instance, object) {", "if false && !managedInfrastructureOwned(instance, object) {",
             INTERNAL_CONTROLLER, "TestManagedInfrastructurePreservesForeignObjects"),
    mutation("managed-infrastructure-live-owner", INTERNAL_CONTROLLER_MANAGED_INFRASTRUCTURE_GO,
             "r.instanceReader().Get(ctx, client.ObjectKey{Namespace: instance.Namespace, Name: name}, object)",
             "r.Get(ctx, client.ObjectKey{Namespace: instance.Namespace, Name: name}, object)",
             INTERNAL_CONTROLLER, "TestManagedInfrastructurePreservesForeignObjects"),
    mutation("managed-infrastructure-write-version", INTERNAL_CONTROLLER_MANAGED_INFRASTRUCTURE_GO,
             "client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})",
             "client.MergeFrom(before)",
             INTERNAL_CONTROLLER, "TestManagedInfrastructureRejectsConcurrentOwnerChanges"),
    mutation("managed-pdb-delete-identity", INTERNAL_CONTROLLER_HANKOKEYCLOAKINSTANCE_CONTRO,
             "r.Delete(ctx, &existingPDB, client.Preconditions{UID: &existingPDB.UID, ResourceVersion: &existingPDB.ResourceVersion})",
             "r.Delete(ctx, &existingPDB)",
             INTERNAL_CONTROLLER, "TestManagedInfrastructureRejectsConcurrentOwnerChanges"),
    mutation("managed-instance-live-intent", INTERNAL_CONTROLLER_HANKOKEYCLOAKINSTANCE_CONTRO,
             "r.instanceReader().Get(ctx, req.NamespacedName, &instance)", "r.Get(ctx, req.NamespacedName, &instance)",
             INTERNAL_CONTROLLER, "TestDeletingKeycloakInstanceStopsReconciliation"),
    mutation("managed-instance-deletion", INTERNAL_CONTROLLER_HANKOKEYCLOAKINSTANCE_CONTRO,
             "if !instance.DeletionTimestamp.IsZero() {", "if false && !instance.DeletionTimestamp.IsZero() {",
             INTERNAL_CONTROLLER, "TestDeletingKeycloakInstanceStopsReconciliation"),
    mutation("metrics-uri-authorization", "internal/observability/tls.go",
             "if allowed[identity.String()] {", "if allowed[identity.String()] || true {",
             "internal/observability", "TestMetricsMutualTLSAuthenticatesAuthorizesAndReloadsTrust"),
    mutation("metrics-client-authentication", "internal/observability/tls.go",
             "tls.RequireAndVerifyClientCert", "tls.NoClientCert",
             "internal/observability", "TestMetricsMutualTLSAuthenticatesAuthorizesAndReloadsTrust"),
    mutation("provider-error-redaction", "internal/keycloak/responses.go",
             "body = []byte(http.StatusText(response.StatusCode))", "body = body",
             INTERNAL_KEYCLOAK, "TestKeycloakGatewaySuppressesNativeErrorBodyBeforeAnyCaller"),

]


class GateError(Exception):
    pass


def apply_mutation(root, item):
    path = root / item["file"]
    original = path.read_bytes()
    before, after = item["before"].encode(), item["after"].encode()
    count = original.count(before)
    if count != 1:
        reason = "already applied" if count == 0 and after in original else f"anchor occurs {count} times"
        raise GateError(reason)
    if before == after:
        raise GateError("mutation does not change the source")
    path.write_bytes(original.replace(before, after, 1))
    return original


def snapshot(source, destination):
    """Copy current tracked/unignored files, including uncommitted development."""
    if destination.resolve().is_relative_to(source.resolve()):
        raise GateError("disposable copy must be outside the working tree")
    result = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
                            cwd=source, capture_output=True, check=True, timeout=30)
    for name in sorted(set(os.fsdecode(result.stdout).split("\0")) - {""}):
        relative = Path(name)
        path = source / relative
        if relative.is_absolute() or ".." in relative.parts or ".git" in relative.parts:
            raise GateError("invalid snapshot path")
        if path.is_symlink() or not path.resolve().is_relative_to(source.resolve()):
            raise GateError("snapshot refuses symlinks")
        if not path.exists():  # Preserve a deletion in the caller's working copy.
            continue
        if not path.is_file():
            raise GateError("snapshot requires regular files")
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)


def run_command(command, root, seconds):
    if seconds <= 0:
        raise GateError("total mutation budget exhausted")
    # A file avoids retaining arbitrary compiler/test output in memory. Kill the
    # process group on expiry/overflow, including test servers started by Go.
    # Go emits module downloads and tool diagnostics on stderr, outside the
    # stdout JSON protocol. Bound both streams but parse only test events.
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as diagnostics:
        process = subprocess.Popen(command, cwd=root, stdout=output, stderr=diagnostics, start_new_session=True)
        deadline = time.monotonic() + seconds
        try:
            while True:
                if os.fstat(output.fileno()).st_size + os.fstat(diagnostics.fileno()).st_size > OUTPUT_LIMIT:
                    raise GateError("test command exceeded output budget")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise GateError("test command timed out")
                try:
                    process.wait(timeout=min(0.25, remaining))
                    break
                except subprocess.TimeoutExpired:
                    pass
            output.seek(0)
            data = output.read(OUTPUT_LIMIT + 1)
            if len(data) + os.fstat(diagnostics.fileno()).st_size > OUTPUT_LIMIT:
                raise GateError("test command exceeded output budget")
            return process.returncode, data.decode("utf-8", errors="replace")
        finally:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()


def go_event(line):
    """Parse one Go JSON test event, refusing crashes as assertion results."""
    try:
        event = json.loads(line)
    except (ValueError, TypeError) as error:
        raise GateError("test command did not produce a complete Go JSON stream") from error
    if not isinstance(event, dict):
        raise GateError("malformed Go test event")
    if re.search(r"panic:|fatal error:|\[build failed\]|DATA RACE", event.get("Output", "")):
        raise GateError("panic, build failure or race is not a security assertion")
    return event


def outcome(returncode, output, item):
    """Use Go events, not an arbitrary nonzero process status, as the oracle."""
    ran = False
    test_results, package_results = [], []
    for line in output.splitlines():
        event = go_event(line)
        if event.get("Package") != item["package"]:
            continue
        action, test = event.get("Action"), event.get("Test")
        if test == item["test"]:
            ran |= action == "run"
            if action in ("pass", "fail", "skip"):
                test_results.append(action)
        elif test is None and action in ("pass", "fail", "skip"):
            package_results.append(action)
    if not ran or len(test_results) != 1 or package_results != test_results:
        raise GateError("expected test did not finish with a matching package result")
    expected = {"pass": 0, "fail": 1}.get(test_results[0])
    if expected is None or returncode != expected:
        raise GateError("expected test did not finish with a matching package result")
    return test_results[0]


def prepare_compilation(source, items, runner=run_command):
    """Bound cold race compilation separately; it never detects a mutation."""
    packages = sorted({item["package"] for item in items})
    started = time.monotonic()
    code, output = runner(["go", "test", "-json", "-race", "-run", "^$", *packages], source, COMPILATION_SECONDS)
    completed = []
    for line in output.splitlines():
        try:
            event = json.loads(line)
        except (ValueError, TypeError) as error:
            raise GateError("compilation did not produce a complete Go JSON stream") from error
        if not isinstance(event, dict) or event.get("Test") is not None:
            raise GateError("compilation unexpectedly executed a test")
        if event.get("Action") in ("pass", "fail", "skip"):
            if event["Action"] != "pass":
                raise GateError("race compilation failed")
            completed.append(event.get("Package"))
    if code != 0 or sorted(completed) != packages:
        raise GateError("race compilation did not complete every selected package")
    return {"result": "pass", "seconds": round(time.monotonic() - started, 3),
            "packages": len(packages), "tests_executed": 0, "budget_seconds": COMPILATION_SECONDS}


def mutate(root, item, baselines, execute):
    """Run one mutation against its baseline; execute runs the item's command."""
    entry = {"name": item["name"], "file": item["file"], "test": item["test"], "phase": "baseline"}
    original = None
    try:
        key = tuple(item["command"])
        if key not in baselines:
            if outcome(*execute(), item) != "pass":
                raise GateError("unmodified baseline test failed")
            baselines.add(key)
        original = apply_mutation(root, item)
        entry["phase"] = "mutation"
        entry["result"] = "detected" if outcome(*execute(), item) == "fail" else "survived"
    except (GateError, OSError, subprocess.SubprocessError) as error:
        entry["result"] = "error"
        # Exception messages from subprocess/OSError can include paths or
        # output. Only our fixed gate diagnostics belong in the report.
        entry["reason"] = str(error) if isinstance(error, GateError) else type(error).__name__
    finally:
        if original is not None:
            (root / item["file"]).write_bytes(original)
    return entry


def qualify(source, items, runner=run_command):
    if not items:
        raise GateError("at least one reviewed mutation is required")
    started = time.monotonic()
    deadline = started + TOTAL_SECONDS
    results, baselines = [], set()
    with tempfile.TemporaryDirectory(prefix="hanko-security-mutations-") as directory:
        root = Path(directory)
        snapshot(source, root)
        for item in items:
            step_started = time.monotonic()
            entry = mutate(root, item, baselines, lambda item=item: runner(item["command"], root, min(COMMAND_SECONDS, deadline - time.monotonic())))
            entry["seconds"] = round(time.monotonic() - step_started, 3)
            results.append(entry)
            print(item["name"] + ": " + entry["result"], flush=True)
            if time.monotonic() >= deadline:
                break
    return {"complete": len(results) == len(items), "result": "pass" if len(results) == len(items)
            and all(r["result"] == "detected" for r in results) else "fail",
            "seconds": round(time.monotonic() - started, 3), "mutations": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--only", choices=[item["name"] for item in MUTATIONS])
    parser.add_argument("--output", type=Path, default=ROOT / ".tools/runs/security/mutations.json")
    args = parser.parse_args()
    items = [item for item in MUTATIONS if not args.only or item["name"] == args.only]
    try:
        compilation = prepare_compilation(ROOT, items)
    except (GateError, OSError, subprocess.SubprocessError) as error:
        report = {"complete": False, "result": "fail", "mutations": [], "compilation": {
            "result": "fail", "reason": str(error) if isinstance(error, GateError) else type(error).__name__}}
    else:
        report = {**qualify(ROOT, items), "compilation": compilation}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(summary).open("a") as output:
            output.write("Security mutations: " + report["result"] + "\n\n| Protection | Result |\n| --- | --- |\n")
            for item in report["mutations"]:
                output.write("| " + item["name"] + " | " + item["result"] + " |\n")
    if report["result"] != "pass":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
