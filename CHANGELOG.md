# Changelog

## 1.3.1

<!-- release-notes:start -->
### Release overview

hankoShell Operator 1.3.1 protects sign-in links when an identity provider leaves a
realm declaration, completes the retirement of leftover roles and groups, and
declares realm languages.

### Before you upgrade

- Install the CRDs of this version first: Helm does not upgrade them.

### Realms

- An identity provider removed from a HankoRealm stays in Keycloak while users are
  still linked to it. `IdentityProvidersReady` reports `UsersRemain`. Deleting it
  would have permanently removed the links those users sign in with.
- `spec.localization` declares the [languages of a realm](docs/applications.md#realm-languages).
  Realms that do not use it keep their settings.

### Cleanup

- `spec.retire` works with the rights granted by the chart: it reads declarations in
  the namespace of the operation. When it cannot read them, it deletes nothing and
  reports `DeclarationsUnavailable`.
- `spec.retire[].groupRoles` takes a realm role away from a group and deletes neither.
- A dry run counts the groups and grants removed by the same operation, and a blocked
  role names the groups that still grant it.
<!-- release-notes:end -->

## 1.3.0

### Release overview

hankoShell Operator 1.3.0 stops rewriting unchanged Keycloak configuration,
protects existing realms from accidental takeover, and adds realm email settings
and the retirement of leftover roles and groups. It supports Keycloak 26.8.4 and
the bounded-delegation extension 0.1.3.

### Before you upgrade

- Install the CRDs of this version first: Helm does not upgrade them.
- A HankoRealm no longer takes over a Keycloak realm that already exists. It
  reports `RealmNotOwned` until an administrator adds the
  [adoption annotation](docs/existing-keycloak-adoption.md#realm-ownership).
  Realms managed by an earlier version keep working. A HankoRealm restored from a
  backup needs the annotation.
- `helm upgrade` is refused when the new values drop a credential Secret that an
  application still uses. Name an intended removal in `sensitiveWrites.revoked`.
- The operator no longer updates the `hanko-api` Deployment. The API chart renders
  the issuer registry from the validated HankoIssuer resources.

### Realms

- The operator compares a realm with its declaration and writes only what differs.
  A converged fleet no longer fills the Keycloak admin event log.
- `securityProfile.adminEventRetentionDays` sets how long Keycloak keeps admin
  events. Setting it deletes older events permanently.
- `spec.smtp` declares the [mail server of a realm](docs/applications.md#realm-email), with a
  password or OAuth2. Credentials are references to a Secret or a Keycloak vault
  entry, never values.
- Keycloak hides stored credentials, so an identity-provider or mail secret changed
  directly in Keycloak is not detected. The operator sends it again when the
  referenced Secret changes.

### Applications and credentials

- `sensitiveWrites.applicationBindings` reserves a credential Secret for one
  application. An application that is deleted and created again has a new UID:
  update its binding.
- A refused Secret write names the Secret and the operation instead of reporting an
  identity-provider failure.
- A projection whose namespace is gone no longer blocks its application. The
  condition `SecretProjections` names the targets to check.

### Organizations and cleanup

- `spec.retire` of a HankoImport deletes
  [leftover realm roles and groups](docs/existing-keycloak-adoption.md#retire-leftover-roles-and-groups)
  once nothing uses them, with a dry run.
- Deleting an organization or a resource server completes when its Keycloak client
  no longer exists.
- Unchanged organization positions are no longer rewritten, and API rate limits are
  respected.

### Security

- Keycloak Admin API paths containing `.` or `..` segments are refused.

### Bounded delegation

- The reviewed extension 0.1.3 is accepted alongside 0.1.0-rc.2, 0.1.0, 0.1.1 and
  0.1.2.

### Dependencies

- Keycloak 26.8.4 replaces 26.8.2 in the qualification matrix.
- Refreshed reviewed Go dependencies.

The documentation is shorter and organized by task.

## 1.2.5

### Release overview

hankoShell Operator 1.2.5 adds delegated OAuth consent for interactive OIDC applications.

A realm administrator can reserve a named OAuth permission and its consent text
for one interactive OIDC client. The application can then request it as an
optional scope. The operator requires user consent and reads back the attachment
before reporting `OAuthConsentReady`.

Removing the declaration revokes the managed scope for new tokens. Previously
issued tokens retain their permissions until they expire. Install the updated
HankoRealm and HankoApplication CRDs before declaring permissions. See the
[Keycloak permissions guide](docs/keycloak-permissions.md) for the required
provider access and rollback sequence.

### Bounded delegation

- The reviewed extension 0.1.2 is accepted alongside 0.1.0-rc.2, 0.1.0 and
  0.1.1. Its software-v1 contract is unchanged.

### Organizations

- HankoOrganization groups carry their slug in the `hanko_slug` attribute.
  Groups created by earlier releases keep their previous slug attribute, which
  the operator no longer qualifies. Rename it to `hanko_slug` before an adopted
  or pending organization reconciles, or the operator reports
  `ManagePreservationUnqualified`.

### Dependencies

- Go 1.27.5 and refreshed reviewed dependencies.

## 1.2.4

### Release overview

hankoShell Operator 1.2.4 qualifies Keycloak 26.8.2 and accepts the
bounded-delegation extension 0.1.1. Custom resources and CRDs are unchanged.

### Keycloak 26.8.2

- Keycloak 26.8.2 replaces 26.8.1 in the qualification window; 26.7.5 remains.
  Existing 26.8.0 and 26.8.1 declarations stay readable.
- Before upgrading Keycloak to 26.8.2, add the built-in `kc-admin-api` client
  scope to the operator's credential client and to every inventory or tenant
  connection client; without it the Admin API answers 401.
- On 26.8.2 an identity holding only `manage-clients` can no longer write
  protocol mappers. Grant `manage-realm` or delegate the operator's mapper types
  in the realm settings; see [Keycloak permissions](docs/keycloak-permissions.md).
- Keycloak 26.8.2 bounds a standard token exchange by its subject token expiry.

These prerequisites come from Keycloak and apply to every operator version.

### Bounded delegation

- The reviewed extension 0.1.1 is accepted alongside 0.1.0-rc.2 and 0.1.0.

### Dependencies

- Go 1.27.4, which fixes GO-2026-6859 in `net/http`, and refreshed reviewed
  dependencies.

## 1.2.3

### Release overview

hankoShell Operator 1.2.3 lets machine-to-machine applications grant declared
realm roles to their own service account and lets an OperatorHub installation
wait for the administrator approval instead of exiting.

### OLM installation approval

- When the bundle is installed before the Subscription supplies the approved
  contract SHA-256, the operator serves its probes only and reports the pending
  approval; it starts no controller and opens no Kubernetes or Keycloak client.
- Supplying the approved Subscription configuration rolls out a pod that verifies
  the installation protections and starts.
- Every other incomplete verification configuration still fails startup.
- The bundle declares `minKubeVersion` 1.34.0; the qualified window remains
  Kubernetes 1.35–1.37.
- The chart references the Keycloak credentials Secret as optional at pod
  creation. A started operator still refuses to run without the credentials.

### Service account realm roles

- Declare `serviceAccountRealmRoles` on an m2m `HankoApplication`; each role must
  also appear in `realmRoleScopes`.
- Only declared and previously granted roles are changed; other mappings are kept.
- Platform-reserved roles are rejected.

Using the field requires `manage-users` for the operator's Keycloak identity; see
[Keycloak permissions](docs/keycloak-permissions.md). Applications that do not
declare it are unchanged.

### Dependencies

- Kubernetes client libraries v0.37.2 and refreshed Go base image.

## 1.2.1

### Release overview

hankoShell Operator 1.2.1 makes declared OAuth access rights effective for
service accounts using client secrets.

### Service account access

- Give service accounts the OAuth access rights declared in Kubernetes.
- Remove undeclared rights and prevent new tokens from requesting them.
- Confirm access rights before delivering new or recovered credentials.

Existing scope declarations now take effect. Review their intended access
rights and the [upgrade guidance](docs/applications.md#service-account-oauth-scopes) before
upgrading. Tokens already issued keep their rights until they expire.

## 1.2.0

### Release overview

hankoShell Operator 1.2.0 brings Theme Studio designs to Keycloak, including
branded authentication emails.

### Themes and branding

- Deploy sign-in and email themes created with Theme Studio.
- Choose email branding independently from sign-in branding.
- Follow theme installation progress and see when the new design is ready, with
  clear errors when Keycloak cannot install it.

## 1.1.0

### Release overview

hankoShell Operator 1.1.0 prepares an OLM distribution for OperatorHub and an
installed A2A/MCP bounded-authority qualification path. The 17
`hanko.sh/v1alpha1` APIs remain experimental. Helm remains available for all
existing profiles; this release keeps experimental lifecycle operations opt-in.

### Security and agent authority

- Update `golang.org/x/net` to 0.62.0 in the operator and embedded Cosign for
  CVE-2026-78661 and CVE-2026-97045. Block fixable UNKNOWN findings while their
  severity is awaiting scoring.
- Bind the embedded Cosign package inventory to the compiled binary SHA-256 and
  check it in both final-image architectures. Deprecated OpenPGP packages remain
  forbidden; raw module-level Trivy results are preserved.
- Use separate A2A, MCP and business API audiences with current software-v1 CRDs.
  The trusted qualification fixture authenticates A2A assignments, obtains fresh
  actor evidence and enforces signed-token resource/tool boundaries at MCP.
- Obtain independent downstream credentials and refuse direct gateway bypasses.
  Trace only allowlisted decisions and per-run opaque identity correlators.
- Add explicit `delegation.taskAuthorization: required`, strict native capability
  gating and legacy-refusal journal encoding. The trusted fixture registers
  exact-input approvals, enforces native online MCP decisions, and tests
  cancellation, approval replay, authority loss and controlled opt-out.
- Default software delegation remains compatible. Human delegation, general
  child-agent execution and production readiness require their own evidence.
- Require the independently versioned Keycloak extension 0.1.0-rc.2 for bounded
  profiles, refusing ambiguous SNAPSHOT builds and unreviewed candidate versions.
  Keep the software-v1 wire contract and use a coordinated provider/operator upgrade.
- Pin the provider's signed-subject correction so recreated client names cannot
  revive previous identities' tokens; publish the provider rollout procedure.

### OperatorHub

- Prepare OperatorHub distribution from the Helm chart, with an alpha channel,
  all 17 CRDs, digest-pinned images and installation in one namespace.
- Verify administrator-approved admission policies, network policies, Pod
  Security and CRD storage before starting an OLM installation. OLM alone owns
  the operator deployment; connected and experimental profiles still use Helm.
- Add reproducible bundle generation and official Operator Framework validation.
  OperatorHub publication remains pending upstream review.
## 1.0.1

### Release overview

hankoShell Operator 1.0.1 updates the embedded image verifier and improves the
standalone onboarding path. The 17 `hanko.sh/v1alpha1` APIs remain experimental;
this patch does not change their schema or enable lifecycle operations.

### Security

- Update embedded Cosign to 3.1.4 and chi to 5.4.0, addressing CVE-2026-114437.
- Use maintained OpenPGP dependencies instead of the deprecated
  `golang.org/x/crypto/openpgp` packages reported by GO-2026-5932. The module-level
  UNKNOWN report can remain in scanners; this is not a claim of an empty report.
- Reject verifier builds that downgrade Cosign or reintroduce those packages.

### Onboarding

- Add a disposable kind demonstration for OIDC registration, explicit adoption
  with a preserved client UUID, and real machine authentication.
- Verify callback changes against the current declared generation and the actual
  Keycloak client, with isolated kubeconfig and owned-cluster cleanup.
- Organize the README around three usage journeys and publish the qualification
  measurements with their limits.
- Align documentation with the public release and the 17-resource API inventory.

See the [standalone chart guide](charts/hankoshell-operator/README.md),
[API scope](docs/operations.md#upgrade-and-rollback), [support window](docs/secure-deployment.md#upgrade-and-rollback) and
[qualification](docs/README.md). Historical endurance results retain their
recorded revisions; the patch has its own final-image qualification.

## 1.0.0


### Release overview

hankoShell Operator 1.0.0 reconciles application identity and access from
Kubernetes into Keycloak. This is the initial operator delivery, with an
experimental `v1alpha1` API.

### Features

- Realms, shared authentication policies and upstream identity providers.
- OIDC SPA, web and machine clients, plus a bounded SAML subset.
- Roles, composites, API permissions and organization grants.
- Credential rotation, workload federation and authorized Secret delivery.
- Bounded delegation through the dedicated Keycloak extension.
- Feature-based Keycloak version eligibility across stable 26.x upgrades, with
  exact tested patches recorded separately and native safety checks preserved.
- Discovery, observation and explicit adoption of existing Keycloak objects.
- Optional signed fleet plans, local pause and reconnect support.
- Precompiled Keycloak theme installation with JAR integrity checks and local image approval.
- Namespace-scoped permissions, provider TLS verification and authenticated metrics.
- Resource-server writes require a current managed application and its exact Keycloak ownership marker.
- Linux AMD64/ARM64 images and Helm installation using immutable image digests.

### Qualification

The API remains in initial development. All 17 `hanko.sh/v1alpha1` resources
use the experimental `v1alpha1` API for both serving and storage.

Endurance and HA/recovery qualification are complete for their recorded scope.
Publication also requires final-candidate qualification and independent
release approval. The current provider window includes the Keycloak 26.8.1
security patch; existing 26.8.0 workload declarations remain readable.
Advanced lifecycle operations, portable restore, the second
provider and connected integrations retain their documented limitations.

See [remaining work](https://github.com/Alien6-Studio/hankoshell-operator/milestone/11),
[API scope](docs/operations.md#upgrade-and-rollback), [support window](docs/secure-deployment.md#upgrade-and-rollback) and
[qualification](docs/README.md).
