# Workload identity and delegation

A Kubernetes workload can authenticate as its `HankoServiceAccount` without a static
client secret:

A Kubernetes workload authenticates as its `HankoServiceAccount` with a projected,
audience-bound, short-lived token through Keycloak federated client authentication
(`client_credentials`), without a static client secret.

The operator manages configuration, ownership and consent. It never issues, stores or
refreshes workload tokens, and authentication grants no resource permission. The API is
experimental (`v1alpha1`).

## 1. Declare the trust

`HankoWorkloadTrust` registers a cluster as an identity provider in a realm. It is shared
by every client that references it.

```yaml
apiVersion: hanko.sh/v1alpha1
kind: HankoWorkloadTrust
metadata: {name: cluster, namespace: auth}
spec:
  realmRef: example
  sourceRef: keycloak              # HankoKeycloakInstance, writer
  dependentReaderRef: keycloak-ro  # HankoKeycloakInstance, read-only inventory
  keycloakAlias: cluster
  provider: Kubernetes
  kubernetes:
    issuer: https://kubernetes.default.svc
    assertionMaxAgeSeconds: 600    # 600-3600, default 600
    clusterAnchor:
      kubeSystemNamespaceUID: <UID of the kube-system namespace>
      apiServerCAHash: <hash of the API server CA certificate>
```

- `mode` is `Manage` (default) or `Observe`. `realmRef`, `sourceRef` and `keycloakAlias`
  cannot change.
- The anchor is checked against the live cluster (kube-system UID, exactly one API server CA)
  and the issuer and keys against public HTTPS discovery; missing or ambiguous state is refused.
- The operator does not repair the client-authentication flow: exactly one active
  `federated-jwt` execution in the native flat `clients` flow is required.
- An existing provider is not claimed by alias: Observe produces an adoption candidate
  (see [adoption](existing-keycloak-adoption.md)).
- Changing `assertionMaxAgeSeconds` affects every dependent client and needs the annotation
  `hanko.sh/workload-trust-age-review`, copied from the displayed review evidence.
- Deleting a trust is blocked while a `federated-jwt` client references it;
  `status.dependents` lists them.

## 2. Bind a service account

```yaml
apiVersion: hanko.sh/v1alpha1
kind: HankoServiceAccount
metadata: {name: worker, namespace: auth}
spec:
  realmRef: example
  clientID: worker
  authentication:
    mode: Kubernetes
    kubernetes:
      trustRef: cluster
      sourceRef: keycloak
      expirationSeconds: 600
      workload:
        namespace: workloads
        serviceAccountRef: worker
        expectedUID: <current UID of the workload ServiceAccount>
```

Omitting `authentication` keeps client-secret authentication. The workload
ServiceAccount UID is checked live; a name, status or copied consent never approves a
replacement. `WorkloadBindingReady=True` and `FederatedModeApplied=True` mean the binding
and the Keycloak configuration were verified, not that the workload authenticated. Kubernetes
mode needs a dedicated ServiceAccount and no client secret; scopes are not supported in
this mode (see [applications](applications.md#service-account-oauth-scopes)).

Optional public metadata goes to an existing ConfigMap named in `runtimeMetadata` (with
`expectedUID`), labelled `hanko.sh/runtime-target: workload-metadata` and annotated with the
`hanko.sh/workload-runtime-` owner (`owner-kind`, `owner-namespace`, `owner-name`,
`owner-uid`) and workload (`service-account`, `service-account-uid`) values. Only
`data.workload-identity.json` is managed; no token or secret is written.

Grant the operator its access in each workload namespace with the chart value
`workloadBinding.grants` (`namespace`, `serviceAccounts`, `configMaps`): `get` on the
named ServiceAccounts, `get`/`patch` on the named ConfigMaps. The chart creates no target.

## 3. Configure the Pod

```yaml
spec:
  serviceAccountName: worker
  automountServiceAccountToken: false
  volumes:
    - name: workload-assertion
      projected:
        sources:
          - serviceAccountToken:
              audience: https://keycloak.example/realms/example
              expirationSeconds: 600
              path: assertion.jwt
```

Mount it read-only (for example `/var/run/hanko/assertion.jwt`), without `subPath`, and
reread it for each authentication; kubelet renews it. Use 600 seconds (accepted: 600 to
3,600, and not above the trust's `assertionMaxAgeSeconds`: otherwise
`ProjectionExceedsTrustAge`). The audience is the realm's assertion audience published in
the metadata.

## Migrating from a secret

Keycloak uses one authenticator per client. Prefer the **two-client migration**: create a
second HankoServiceAccount in Kubernetes mode for the same workload ServiceAccount, switch the
consumers, test the API, then retire the old client. A **same-client cutover** interrupts
authentication until the workload works and is refused unless reviewed: set
`authentication.transition` (`strategy: CoordinatedCutover`, `requestID`,
`preparedWorkloadRevision`) and the annotation `hanko.sh/workload-auth-approval` bound to the
current client UUID. The secret is cleaned only after a separate approval tied to a real
workload test.

## Deleted or replaced service accounts

When the approved ServiceAccount is missing, terminating or replaced, the operator disables
the owned federated client and stops delivering metadata. A `CleanupConflict` keeps the
finalizer: resolve it with the target owner, never by removing the finalizer.

## Limits

- Keycloak matches issuer and subject, not the ServiceAccount UID. Deleting a Pod or
  ServiceAccount does not revoke its assertion in Keycloak. Assertions are reusable until
  they expire or exceed the accepted age (the native setting is an age limit, not a
  maximum token lifetime), and issued access tokens can outlive them. Disabling a client
  revokes nothing already issued.
- Concurrent Keycloak administrators can race; a watch namespace does not isolate hostile
  resource authors.
- Not implemented: remote-cluster binding, SPIFFE, Pod injection, TokenReview.

## Delegation

An agent can act for another identity within explicit bounds (permissions, audience,
depth, lifetime). Stock Keycloak does not enforce them, so the operator refuses delegation
settings (`delegation` on a HankoResourceServer) unless the
[bounded delegation extension](https://github.com/Alien6-Studio/keycloak-bounded-delegation)
is installed in Keycloak and selected for the realm. Ordinary token exchange never enables
it.

- Delegated permissions must be contained in the grants of both identities. Excess is
  reported with the permission, resource and scope; only attenuated permissions are issued.
- Manage these grants only through their Kubernetes resources; adoption refuses delegation.
- Withdrawing a grant disables issuance first; an offline token remains valid until its
  short expiry. On `CleanupConflict`, remove the foreign dependency through its owner and
  let the operator retry. Never force-remove the finalizer or delete foreign permissions.
- The writer needs `manage-clients` on the target realm, which is realm-wide.
- Not qualified: human delegation, Keycloak failover and signing-key rotation.
