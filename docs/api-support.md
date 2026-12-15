# API support and compatibility

All 17 resources are served and stored as `hanko.sh/v1alpha1`, without a
conversion webhook. Every API is experimental: no backward-compatibility promise
has been selected, and publishing an operator release does not graduate an API.
The [machine-readable inventory](../tools/qualification/config/contracts/api-support.json)
classifies every top-level spec/status field group of every CRD, plus the
provider-native groups. A typed native field does not imply provider portability.
Conditions, observed state and plan hashes are evidence, not authorization.

<!-- api-support:start -->
All 17 `hanko.sh/v1alpha1` resources are experimental; no public API compatibility commitment has been selected. Storage uses the same `v1alpha1` version.

| Resource | Surface | Compatibility |
| --- | --- | --- |
| `HankoApplication` | standalone IAM | experimental |
| `HankoEmailProvider` | deprecated | experimental |
| `HankoIAMProfile` | standalone IAM | experimental |
| `HankoImport` | instance and operations | experimental |
| `HankoIssuer` | standalone IAM | experimental |
| `HankoKeycloakInstance` | instance and operations | experimental |
| `HankoMeshService` | connected | experimental |
| `HankoOperation` | instance and operations | experimental |
| `HankoOrganization` | standalone IAM | experimental |
| `HankoRealm` | standalone IAM | experimental |
| `HankoResourceServer` | standalone IAM | experimental |
| `HankoRole` | standalone IAM | experimental |
| `HankoServiceAccount` | standalone IAM | experimental |
| `HankoSnapshot` | instance and operations | experimental |
| `HankoTenant` | connected | experimental |
| `HankoTheme` | instance and operations | experimental |
| `HankoWorkloadTrust` | standalone IAM | experimental |

| Additional surface | Compatibility |
| --- | --- |
| Delegation and agent identity | experimental |
| Second IAM provider | experimental |
| Hub and Continuum | alpha |
| Mesh traffic enforcement | experimental |
| Portable backup and restore | experimental |
| Managed lifecycle | experimental |
| Cloud, CNI and CSI | experimental |
<!-- api-support:end -->

## Evidence and limits

- Realm, profile, role and resource-server semantics use the
  [IAM contract engine](architecture/iam-contract-engine.md). Its unit, API and
  HTTPS provider fixtures qualify the named mappings, not every native field or
  a future stable schema.
- Application OIDC/SAML, native mapper boundaries and runtime outputs follow the
  [application identity contract](architecture/application-identity.md).
- Organizations and structural grant provenance follow the
  [organizational authorization contract](architecture/organizational-authorization.md).
- Service accounts and workload trust retain the exact credential, issuer,
  lifetime and version boundaries in the [permission inventory](keycloak-permissions.md)
  and [installed qualification](secure-deployment.md). They do not imply arbitrary
  provider versions or fleet-wide support.
- Service-account OAuth scopes reconcile existing native scope attachments with
  explicit omitted/empty semantics, described in
  [scope management and rollback](service-account-oauth-scopes.md). Shared realm
  scope definitions remain administrator prerequisites.
- Instance management, issuer publication, import, theme builds, configuration
  snapshots and operations retain their individual
  [operational limitations](secure-deployment.md#privileged-lifecycle-behavior-and-limits).
  The installed lifecycle evidence is the same-namespace, external-source,
  configuration-only Clone alias on Kubernetes 1.37.0 / HTTPS Keycloak 26.8.0.
  Upgrade, DBSwitch, managed-source Clone and portable database restore remain
  unqualified as installed provider workflows.
- Tenant/Hub and mesh resources are connected surfaces outside the standalone IAM
  core. Mesh registration is audit/projection, not traffic enforcement.
  `HankoEmailProvider` is retained as a deprecated API; its controller does not
  provide email delivery.
- Bounded delegation requires the
  [dedicated extension and its qualification](architecture/delegation-and-agent-identity.md).
  Stock Keycloak retains the documented native counterexamples; missing extension
  capabilities refuse delegation. The second adapter and connected fleet retain
  their own experimental scope and installed evidence.

These are fixture and installed-test boundaries, not evidence of production use.

## Changing the API

Prefer additive optional fields. A required field, tighter validation, changed
default, enum narrowing, list/map topology change, rename or removal needs
explicit review, fixtures covering the new behavior, and migration and rollback
notes in the same change. Update the inventory and CHANGELOG when a field group
or classification changes.

`make preflight` compares the exported Go types and CRD schemas with their
reviewed snapshots (`go_api_contract`, `compatibility_gate`, `stable_contract`).
Review a reported difference before updating a snapshot; never regenerate a
snapshot to silence a failure. Real API-server tests cover admission, typed
read-back, status, field ownership and unknown-field rejection for every CRD.

## Upgrading and rolling back

Helm does not update existing CRDs. Apply the reviewed CRDs before changing the
operator image, keep a private backup of the CRDs, resources and provider
configuration, and verify that existing resources remain readable and reconcile.

Preserve object UIDs, owner references, approval bindings, provider ownership
markers, rotation journals and recovery checkpoints. Clearing status or adding
ownership markers to bypass a refusal is not a migration. An older image may not
understand newer checkpoints: inspect in-flight operations first, and stop
affected writers when their authority or pending state cannot be established.
External Keycloak effects and runtime outputs do not roll back with the image.

Security fixes target the latest patch of the latest public minor release; see
[SECURITY.md](../SECURITY.md) and the [support window](support-window.md).
Report real installations and upgrade paths with the
[compatibility issue form](../.github/ISSUE_TEMPLATE/compatibility_evidence.yml),
without credentials, hostnames or raw logs. Lifecycle APIs stay experimental and
disabled by default; see [ADR-011](architecture/decisions/ADR-011-experimental-lifecycle-authority.md).
