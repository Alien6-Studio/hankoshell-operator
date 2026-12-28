# Secure deployment

How to install the operator and which security decisions you make doing it. Read
it with the [chart configuration](../charts/hankoshell-operator/README.md), the
[values](../charts/hankoshell-operator/values.yaml) and the
[security policy](../SECURITY.md).

The Kubernetes API server, cluster administrators and the configured Keycloak are
trusted. Anyone who can change the watched CRDs or the operator's credentials can
act within the operator's Keycloak authority, and the watch namespace is not a
boundary between hostile tenants. Limit access with Kubernetes RBAC and protect
Secrets at rest.

## Install

1. Pick an immutable image digest from a verified release (below).
2. Choose a dedicated watch namespace and one owner per Keycloak object. Create a
   Keycloak service-account Secret with `client-id` and `client-secret`, granted
   only the [permissions it needs](keycloak-permissions.md). Set
   `controlPlane.fleetAuthorityRealm` and `authorizedClients` for your real
   authority realm; the defaults are not discovery.
3. Configure verified HTTPS for Keycloak and replace the placeholder URL.
4. Give exact Kubernetes API Service and endpoint addresses and ports, DNS
   destinations, and Keycloak pod labels or external addresses. Your CNI must
   enforce NetworkPolicy.

```yaml
image:
  digest: "sha256:<verified-operator-image-digest>"
keycloak:
  url: https://keycloak.auth.svc.cluster.local:8443
  credentialsSecret: keycloak-ops-credentials
  caSecret: keycloak-admin-ca
controlPlane:
  fleetAuthorityRealm: hanko
  authorizedClients: [hanko-dashboard]
networkPolicy:
  enabled: true
  kubernetesAPIServiceCIDRs: ["<ip>/32"]
  kubernetesAPIEndpointCIDRs: ["<ip>/32"]
  kubernetesAPIEndpointPorts: [443, 6443]
  keycloakNamespace: auth
  keycloakSelector: {app: keycloak}
  keycloakPorts: [8443]
```

Use `/128` for IPv6. For an external Keycloak set `keycloakSelector: null`,
`keycloakExternalCIDRs` and `keycloakExternalPorts`.

Then apply the CRDs and install as in the [README](../README.md#install). For the image
policy (theme Jobs, managed Keycloak image updates, Hub self-updates), create the ConfigMap
and install the [admission policy](../config/security/operator-image-policy-admission.yaml)
(it binds namespace `auth`; adapt it); an empty policy denies new workload images.

The pod runs without root or capabilities, with seccomp and a read-only root filesystem.
`hardening.appArmor: true` needs AppArmor on every eligible node;
`hardening.userNamespaces: true` needs Kubernetes 1.36+, Linux 6.3+ and a compatible
runtime. The chart accepts Kubernetes **1.35 to 1.37**. Enforce Restricted Pod Security on
the namespace (`enforce-version` = your cluster minor).

### Verify the image

Install the digest of a published chart, never a `staging-*` reference. Each
release ships a signed multi-architecture index, SBOM, provenance, the
vulnerability report and a timestamped receipt. Check the signer identity, not only
the digest. The [vulnerability gate](../SECURITY.md#final-oci-image-vulnerability-gate)
blocks fixable HIGH and CRITICAL findings.

### Exact Secret and Deployment write authority

You approve every Secret and Deployment the operator may write:

```yaml
sensitiveWrites:
  secrets: [hanko-app-orders, hanko-sa-billing-worker]
  deployments: [reviewed-keycloak]
  projections:
    - namespace: orders
      secrets: [orders-credentials]
      create: false
```

The empty defaults grant nothing. Updates use exact `resourceNames`, and mandatory
`ValidatingAdmissionPolicy` bindings deny other names and namespaces on CREATE,
UPDATE and DELETE (RBAC cannot restrict CREATE by name). They fail closed and cannot
be disabled through values.

- Credential Secrets are named `hanko-app-<clientID>` or `hanko-sa-<clientID>`;
  when that is not a valid DNS subdomain (253 bytes), `hanko-app.<sha256>` or
  `hanko-sa.<sha256>` of the exact UTF-8 client ID. SAML and public SPA clients
  need none.
- Projections grant get/patch on named Secrets; `create: true` allows creating
  them. Rotation targets are approved separately. Hub approves only its token Secret.
- Only Opaque Secrets are written. A refusal appears as `CredentialReadDenied` or
  `CredentialWriteDenied`, naming the operation and Secret.
- Deployment writes need Pod Security `enforce=restricted` on the namespace.
- Apply new grants before upgrading: a missing grant leaves the CR unready. Never
  remove the admission policy to fix it.

To reserve a Secret for one application add `applicationBindings` (`applicationUID`,
`secrets`) under `sensitiveWrites`; a recreated application has a new UID, so update the
binding first.

`helm upgrade` is refused when the new values drop a Secret still in use (not checked
by `helm template`, `helm lint` or GitOps renderers). Remove the projection first, or
revoke on purpose with `sensitiveWrites.revoked: ["orders/orders-credentials"]`.

If access is already gone, `SecretProjections` is `False` with reason
`RemovedProjectionUnreachable`: restore the grant, or accept the listed targets with
`kubectl annotate hankoapplication orders hanko.sh/release-secret-projections=old-namespace/orders-credentials`
and rotate the client credential.

## Keycloak authority and ownership

Use a dedicated service account per realm with the
[tested permissions](keycloak-permissions.md), never master `admin`, `realm-admin`
or `create-realm`.

- A `HankoRole` needs `manage-realm`, which can also change realm security or
  **delete the realm**.
- On Keycloak 26.7.5 `view-clients` reads client secrets; from 26.8 that takes
  `manage-clients`. Organization principals also need `view-users`.
- Master is hardened only with `spec.hardenMasterRealm: true` (`manage-realm` on master).

The operator marks each Keycloak object it creates with the UID of its declaring
resource and never writes to an object owned by another resource or to an unmarked
one; use the [adoption guide](existing-keycloak-adoption.md). A realm owned
elsewhere gives `RealmNotOwned`. Deleting a managed realm deletes **all its
contents**, including objects created outside the operator: back it up first.
`Observe` mode leaves Keycloak unchanged on delete. A credential Secret with
another owner is a conflict; changing an application's protocol means recreating it.

Tested Keycloak versions are in the table at the end. Realm-scoped credentials
cannot read the server version, so `status.keycloakVersion` can be empty.

## Keycloak transport

Verified HTTPS is required for every Keycloak connection. An enabled Keycloak with
an empty URL fails rendering.

| Transport | Standard | Enterprise | Trust |
| --- | --- | --- | --- |
| HTTPS, public CA | Accepted | Accepted | System roots |
| HTTPS, private CA | Accepted | Accepted | `keycloak.caSecret`/`caKey`, or `spec.tlsCARef` |
| HTTP, default | Rejected | Rejected | None |
| HTTP, `keycloak.allowInsecureHTTP: true` | Accepted | Rejected | None |

Standard needs TLS 1.2 or later, enterprise TLS 1.3. Certificate chain and hostname
are always verified, redirects are refused and there is no skip-verify option.
Responses are capped (1 MiB Admin, 64 KiB token, 8 KiB errors) and never used
partially: check Keycloak before retrying a write by hand. URLs must be HTTP(S)
origins with an optional context path such as `/auth`; userinfo, queries and
fragments are rejected.

The HTTP exception gives **no confidentiality, integrity or server authentication**; use
it only on an independently trusted network (`profile: standard`,
`keycloak.allowInsecureHTTP: true`, `networkPolicy.keycloakPorts: [8080]`).

Outside Helm the switch is `HANKO_KEYCLOAK_ALLOW_INSECURE_HTTP=true`. It is
process-wide and never granted by a CRD. Old HTTP values are not converted on upgrade.

### Managed Keycloak

`HankoKeycloakInstance` with `spec.mode: managed` serves HTTPS from a same-namespace
`kubernetes.io/tls` Secret (`spec.managed.tlsSecretRef`); a missing or invalid certificate
blocks changes (`TransportError`). The operator issues no certificates. Set `adminRef`,
`tlsCARef` (omit for a public CA), `managed.image` (a signed **optimized** image built with
`KC_HEALTH_ENABLED=true`, `KC_HTTP_RELATIVE_PATH=/` and `KC_HTTP_MANAGEMENT_RELATIVE_PATH=/`;
the operator runs `start --optimized`) and `managed.database.name`. The admin URL must be
HTTPS and match the certificate. For trusted HTTP (standard profile only) set both
`spec.managed.allowInsecureHTTP` and `keycloak.allowInsecureHTTP` to true.

By default an instance only probes Keycloak. `spec.hardenMasterRealm: true` or
`spec.rotateAdminCredentials: true` hand those tasks over (schedule `HANKO_KC_SA_MAX_AGE`,
90 days; see [rotation](keycloak-permissions.md#credential-rotation)).

## Metrics

Off by default. When enabled they need TLS 1.3, trusted client certificates and
exact authorized SPIFFE URI SANs, from pre-existing namespace Secrets. There is no
plaintext mode. See [secure metrics](operations.md#secure-metrics).

## Enterprise profile and Hub

`profile: enterprise` needs `hub.enabled`, `continuum.enabled`, the baseline NetworkPolicy and a
full image digest. Continuum is a separately installed node DaemonSet; the operator never
holds its keys. Set the exact HTTPS Hub origin, the private relay IP and the Hub TLS
hostname (TLS 1.3, no proxies or redirects). Enrollment needs a single-use token, an HTTPS
bootstrap endpoint and bootstrap CIDRs; afterwards remove the token and clear the CIDRs.

- By default a bundle is authenticated by an HMAC derived from the bearer token: integrity
  for token holders, not publisher identity, with no expiry or replay protection. Use HTTPS,
  rotate the token, and revoke it after a leak. Better: [signed fleet plans](operations.md#signed-fleet-plans).
- A bundle (at most 200 objects) writes only objects labelled with its exact
  `hanko.sh/tenant` (else `BundleTenantConflict`), never owner references, finalizers, status
  or `hanko.sh/` metadata; a field owned by another manager gives `BundleObjectConflict`.
  Applying is not transactional. A resource of an unregistered tenant reports
  `TenantClientUnavailable` and keeps its finalizers.
- **Operator update.** The operator patches itself only with a local `operator-update`
  approval matching digest, version and revision plus a valid publisher signature. Set
  `imageVerification.policyConfigMap`, the admission policy and
  `imageVerification.egressCIDRs`. An approval in `policy.json` holds `purpose`
  (`operator-update`), `image` (digest), `revision`, `release_version`, and for the official
  release `certificate_identity` (the release workflow at the tag) and
  `certificate_oidc_issuer` (`https://token.actions.githubusercontent.com`); a signed mirror
  uses `key_file` (public key) instead. Remove an approval to withdraw it.

## Organization projection

`HankoOrganization` manages groups, role mappings and native Organizations without the
hankoShell API. Projecting positions to the API is installation-wide: set
`organizationProjection.enabled`, `apiURL`, the token Secret and key, and the API egress
(HTTPS for enterprise). An API failure sets `Projection=False` and never blocks Keycloak
convergence. Clean child organizations before the parent. The `manage-users` role of the
group API also grants user authority in the realm.

## Runtime delivery and workload identity

[Runtime bindings](applications.md#runtime-bindings) and
[workload identity](workload-identity.md) write only to targets you grant by name with
`workloadBinding.grants` (`namespace`, `serviceAccounts`, `configMaps`). The operator never
requests a token or changes a Pod. Removing consent stops delivery and blocks cleanup
(`CleanupConflict`); revoke the Keycloak credentials yourself.

## Privileges of the operator

The default Role covers reconciliation and Jobs in the release namespace including
its Secrets, so keep hostile tenants out of it. Cluster-scoped access is node `get`,
named `kube-system` Namespace `get`, and for Hub decommission `get`, `patch`,
`delete` on the release's two named reader ClusterRoles and bindings. Transport
decommission needs namespace-wide Secret `get/list/delete` for Helm bookkeeping:
use a dedicated transport namespace.

## Lifecycle operations (experimental)

`HankoOperation` (`Upgrade`, `Clone`, `DBSwitch`) and `HankoSnapshot` are off by default
(`lifecycle.enabled: false`: no RBAC, no controllers). `Upgrade` changes a managed
instance's image without checking compatibility; `Clone` aliases an instance and imports its
configuration (no database or data copy; `includeData: true` is refused); `DBSwitch` changes
the database Secret reference and moves no data. There is no rollback and `dryRun` does not
check feasibility: back up and test the restore first, and run one operation at a time.

Enable with `lifecycle.adminGroups: [platform-lifecycle-admins]`. A request waits with
`Authorized=False/ApprovalRequired` until an independent administrator approves it:

```sh
kubectl get hankooperation upgrade -n auth -o json | python3 -m tools.operations.lifecycle_approval > approval.json
kubectl patch hankooperation upgrade -n auth --type=merge --patch-file=approval.json
```

A spec or source change invalidates the approval; remove it with
`kubectl annotate hankooperation upgrade -n auth hanko.sh/lifecycle-approval-` (accepted
Jobs and patches continue, so inspect the real state).

A `HankoSnapshot` with `spec.includeData: true` (managed mode, `backupPVC`, `backupImage`,
`backupSecretRef`) runs a `pg_dump` Job. There is no default image: approve the digest in
`policy.json` of `imageVerification.policyConfigMap` with `"purpose": "database-backup"`,
`image`, `revision` (the `hanko.git.revision` annotation) and a `key_file` public key.
Without a valid approval the snapshot fails with `UntrustedBackupImage` and no Job runs. The
backup Secret provides `PGHOST`, `PGDATABASE`, `PGUSER`, `PGPASSWORD` (optionally `PGPORT`,
`PGSSLMODE`), must differ from the instance's admin, database and TLS Secrets, and should use
a read-only database identity. The image needs `pg_dump` and runs as UID/GID 70, read-only
root, no capabilities; configure default-deny networking and verified database TLS
yourself. Cross-version backup and restore are not qualified.

## Upgrade and rollback

Follow [upgrading and rolling back](operations.md#upgrade-and-rollback). The
versions tested together:

<!-- support-window:start -->
| Component | Exact qualification versions | Default |
| --- | --- | --- |
| kubernetes | `1.35.0`, `1.36.2`, `1.37.0` | `1.37.0` |
| keycloak | `26.7.5`, `26.8.4` | `26.8.4` |
<!-- support-window:end -->
