# Operations

Runbooks for running the operator. Install and hardening are in
[secure deployment](secure-deployment.md). Several paths below have not been qualified against a live Hub or production cluster:
test them in your environment first. Never put `helm get values --all` in a report: values
can hold credentials.

## Secure metrics

Metrics are off unless mTLS is configured. Create the Secrets in the release namespace
(identity Secrets hold `tls.crt` and `tls.key`, CA Secrets hold `ca.crt`):

```yaml
metrics:
  enabled: true
  tls:
    serverSecret: metrics-server
    clientCASecret: metrics-client-ca
    allowedClientURIs:
      - spiffe://monitoring.example/prometheus/platform
  serviceMonitor: {enabled: true, labels: {release: prometheus-stack}, serverCASecret: metrics-server-ca, clientSecret: prometheus-client}
  networkPolicy:
    namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}
    podSelector: {matchLabels: {app.kubernetes.io/name: prometheus, prometheus: platform}}
```

The server certificate must cover `<operator-fullname>-metrics.<namespace>.svc`. TLS 1.3 and an
exact allowed client URI are required. Certificates reload on each handshake; rotate with
overlapping trust, then remove the old CA. Verify that your CNI enforces the NetworkPolicy.
Example alerts: [`config/prometheus/alerts.yaml`](../config/prometheus/alerts.yaml).

## Signed fleet plans

With the Hub enabled, the operator verifies Ed25519-signed plans against a local trust root:

1. Put the publisher public keys and exact tenant, cluster, namespace and source tuples in
   `trust.json` of the ConfigMap `hanko-fleet-plan-trust` (same namespace). The private
   signer stays outside the cluster.
2. Install [the trust admission policy](../config/security/fleet-plan-trust-admission.yaml)
   first (default namespace `auth`: edit if different). Only administrators allowed
   `update` on `kube-system/hanko-fleet-trust-authority` may change the root; never grant
   that to the operator or to resource authors.
3. Enable `hub.enabled` and set `fleetPlanVerification.trustConfigMap` to that name. The Hub
   route must serve `application/vnd.hanko.fleet-plan+json`.
4. Read `status.fleetPlan` and `Synced`. Rotation needs a locally approved new key ID and a
   higher-sequence plan.

`FleetSignatureInvalid`, expiry, sequence rollback, target mismatch, revoked trust or a local
pause stop mutation: keep the checkpoint and ask the issuer for a fresh signed plan. Never
lower the checkpoint, extend an expiry or set trust from remote input. Once a signed
checkpoint exists, removing the setting or the trust fails closed, and an older binary cannot
enforce it: to roll back, suspend the operator and review the real child state. Controllers
keep acting on declarations delivered before a plan expired.

## Upgrade and rollback

All CRDs serve and store the experimental `v1alpha1` API; there is no supported public
cross-release migration path yet, and the managed Upgrade and database-switch operations are
not qualified. Do not use those resources in place of a tested migration.

- Helm does not update CRDs in `crds/`. Apply the reviewed CRDs **before** changing the
  image (`kubectl apply --server-side -f "$chart_path/crds/"`), keep a private backup of the
  CRDs, resources and provider configuration, and check that existing resources stay
  readable and reconcile. Realm-filtered ownership reads need the selectable field: check
  `kubectl -n "$namespace" get hankoapplications --field-selector="spec.realmRef=$realm" --limit=1 -o name`
  (same for `hankoserviceaccounts`); an unsupported-selector error blocks the upgrade.
- Keep object UIDs, owner references, approvals, ownership markers, rotation journals and
  checkpoints. Clearing status or adding markers to bypass a refusal is not a migration.
  An older image may not understand newer checkpoints: inspect in-flight operations and
  stop writers when their state is unclear. Keycloak changes and runtime outputs do not
  roll back with the image.
- `helm upgrade` back to the previous chart and values reverts configuration only. Old
  releases served metrics over plain HTTP: disable metrics or restore equivalent trust
  before such a rollback.
- Security fixes go to the latest patch of the latest public minor release (see
  [SECURITY.md](../SECURITY.md)). The supported Kubernetes and Keycloak window is the
  generated block in [secure deployment](secure-deployment.md#upgrade-and-rollback).

Changing the API (contributors): prefer additive optional fields; a required field, tighter
validation, changed default, rename or removal needs fixtures and migration and rollback
notes in the same change. `make preflight` compares exported types and CRD schemas with
reviewed snapshots: review a difference, never regenerate a snapshot to silence it.

## Leader failover and provider outage

`kubectl -n "$namespace" get lease hanko-operator.hanko.sh -o jsonpath='{.spec.holderIdentity}'`
shows the leader; deleting the confirmed leader Pod hands the lease to another replica.
During a provider outage keep fail-closed states and do not restart every replica. Repair
the CA, endpoint or credential through your administrator process, restart the Deployment
only when the Keycloak trust loaded at start changed, and wait for the current
`observedGeneration`. Never disable TLS verification or paste provider error bodies in a ticket.

### Provider refusal reasons

| Reason | Action |
| --- | --- |
| `ProviderAuthenticationFailed` | Repair the credential through its owner; keep pending rotation state |
| `ProviderPermissionDenied` | Restore the reviewed [permission profile](keycloak-permissions.md); never use a broad admin credential |
| `ProviderThrottled`, `ProviderUnavailable` | Restore service or capacity; retries are bounded |
| `ProviderObjectNotFound`, `ProviderConflict`, `OwnershipConflict` | Check ownership in Keycloak; never recreate or relabel foreign data |
| `ProviderTLSVerificationFailed`, `ProviderTransportFailed` | Restore the CA, hostname and reachability; an interrupted write needs read-back |
| `ProviderResponseTooLarge`, `ProviderResponseIncomplete`, `ObservationIncomplete` | Restore a complete response; partial data never proves synchronization |
| `StalePlan`, `DriftDetected` | Let fresh reads compile a new plan; never reuse an old approval |
| `WorkloadBindingUnavailable`, `WorkloadTrustNotReady` | Restore the live workload UID, trust and native authentication |
| `Unsupported`, `ProviderRequestRejected` | Keep the refusal; use a supported configuration |

## Rotation and audit refusal

`RotationFailed`, `SecretRotationFailed`, `SecretRotationRecoveryRequired`,
`CredentialRotationReady=False` and `AuditRecorderUnavailable`: keep the current Secret, the
pending credential and the recovery journal, and never edit them to force Ready. Restore
provider access or the audit recorder and rotation resumes. After a rotation, roll the
consumer and confirm a real login.

## Adoption conflicts, cleanup conflicts and stuck finalizers

`AdoptionRequired`, `AdoptionConflict`, `CleanupConflict`, ownership loss or an incomplete
inventory: keep the Keycloak data and the finalizer, read the ownership UID, generation and
condition reasons, and check dependencies in Keycloak with an administrator. Never change an
owner marker to make a foreign object look owned. See [adoption](existing-keycloak-adoption.md).

A terminating realm with `Synced=False/DependenciesRemain` waits until every local reference
(roles, organizations, resource servers, workload trusts, tenants, Observe declarations) is
gone: delete them in dependency order, never force-remove finalizers.

### Audited finalizer release (last resort)

For when normal recovery cannot finish and two administrators accept **orphaned Keycloak
state and Kubernetes garbage collection**. The tool never contacts Keycloak. Supported kinds:
Application, Realm, Role, Organization, ServiceAccount, WorkloadTrust, Theme and
ResourceServer (finalizers allowlisted in `tools/operations/finalizer_recovery.py`); never
patch `finalizers: []`.

1. A cluster administrator installs `config/recovery/{approval-policy,audit-access,target-access}.yaml`
   (the last in the target namespace); the operator gets none of these rights. Map two human
   identities to the groups `hanko:recovery-executors` and `hanko:recovery-approvers` with
   distinct usernames (service accounts and `system:` users are refused). These are privileged
   roles: restrict them and keep external API audit logs.
2. Freeze Helm and GitOps and scale **every** operator Deployment to zero; the tool refuses
   otherwise.
3. Plan, request, approve (by the other identity, after reviewing the effects) and execute.
   The plan is a private file valid 15 minutes (`--ttl` 60 to 3600 seconds):

```sh
python3 -m tools.operations.finalizer_recovery --context "$executor_context" plan \
  --kind HankoRole --namespace "$ns" --name "$name" --finalizer hanko.sh/role-cleanup --output "$plan"
python3 -m tools.operations.finalizer_recovery --context "$executor_context" request --plan "$plan"
python3 -m tools.operations.finalizer_recovery --context "$approver_context" approve --plan "$plan" \
  --accept-orphaned-provider-state-and-garbage-collection
python3 -m tools.operations.finalizer_recovery --context "$executor_context" execute --plan "$plan" \
  --accept-orphaned-provider-state-and-garbage-collection
```

4. The tool never retries a write. After an interruption run `observe --plan "$plan"` for a
   read-only receipt; if the finalizer is still present, investigate and make a **new plan**
   and approval. Then clean up Keycloak and restore the replica count yourself.

## Decommission

Tenant decommission needs an authenticated Hub command. `DecommissionExpired`: get a new
command with a fresh validity window from the issuer. `DecommissionBlocked`: repair the
transport release, namespace and dependencies. `DecommissionFailed`: the command is kept for
redelivery. Do not fake a Hub confirmation. Helm uninstall alone proves no Keycloak cleanup
and deletes no CRDs, audit records or Secrets; never delete a namespace to clear finalizers.
After confirming owned resources are cleaned up: `helm uninstall "$release" -n "$namespace" --wait`.

## Incident evidence without secrets

Share only public fields: image digest, chart and Kubernetes/Keycloak versions, kinds,
condition type, status and reason, generation, counts and lease holder. Never upload Secrets,
kubeconfig, tokens, raw specs, Helm values, provider bodies or unfiltered logs. Security
reports follow [SECURITY.md](../SECURITY.md).
