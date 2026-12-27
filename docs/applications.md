# Applications, scopes and realm email

`hanko.sh/v1alpha1` is experimental (initial development); Keycloak is the only
implemented backend.

## OIDC and SAML applications

`HankoApplication.spec.protocol` is `oidc` (default) or `saml`. For OIDC, `spec.webOrigins`
sets CORS origins: omitted keeps `["+"]` (derived from the redirect URIs), `[]` disables
them, at most 64 HTTP(S) entries. Declare current origins before upgrading an existing
installation.

```yaml
apiVersion: hanko.sh/v1alpha1
kind: HankoApplication
metadata:
  name: finance-portal
  namespace: auth
spec:
  realmRef: enterprise
  clientID: https://finance.example.com/saml   # the SP entity ID
  protocol: saml
  saml:
    assertionConsumerServices: [https://finance.example.com/saml/acs]
    requireSignedAssertions: true
    nameIDFormat: persistent
```

For SAML, `assertionConsumerServices` is an exact set of 1 to 8 HTTPS URLs (no wildcard,
userinfo, query or fragment). `requireSignedAssertions` defaults to true and cannot be false.
`nameIDFormat` defaults to `persistent` (also `transient`, `email`, `unspecified`). SAML
rejects `type`, `webOrigins`, OIDC callbacks, `tokenClaims`, `identityMappings`,
`realmRoleScopes`, `serviceAccountRealmRoles`, rotation policies and secret projections.
Unsupported: single logout, signed SP requests, encrypted assertions, artifact and ECP
flows, IdP-initiated login. Unsigned AuthnRequests do not authenticate the SP: the
application must validate each response.

Status: `status.oidcEndpoints` or `status.samlEndpoints`. `Ready` proves the provider
configuration and `Operational` the discovery or metadata check; neither proves every
production login. Observe reports findings without writes.

### Ownership and legacy clients

A client carrying another HankoApplication UID cannot be adopted, updated or deleted. A
protocol conflict reports `ProtocolMismatch`; converting an owned client between OIDC and
SAML reports `ProtocolChangeRequiresRecreation`: delete the HankoApplication, wait for
cleanup, then create the new one (new Keycloak UUID; roles, credentials and sessions can be
invalidated). A client created before UID markers needs an administrator migration:

1. Reconcile; `OwnershipApprovalRequired` exposes `status.observedStateHash`. Review the
   actual client, roles and mappers.
2. Set `hanko.sh/migrate-keycloak-client-uuid` (the exact client UUID) and
   `hanko.sh/migrate-keycloak-observation` (the reviewed hash), then reconcile.
3. For a confidential client with an existing Secret, an ownerless Secret can be attached by
   an administrator with a controller owner reference; a foreign-owned one is never rebound.
4. Verify Ready, then remove the annotations. UUIDs, roles, mappers and credentials are
   preserved; old undeclared broker mappers need manual cleanup.

## Runtime bindings

`spec.runtimeBindings` (at most 32, keyed by `name`, `Manage` mode) delivers public metadata
and, for confidential OIDC web or M2M clients, credentials to a workload namespace. SPA and
SAML bindings are metadata only.

```yaml
spec:
  realmRef: example
  clientID: payment-api
  type: m2m
  runtimeBindings:
    - name: api-worker
      workload: {namespace: payments, serviceAccountRef: payment-api}
      publicMetadata: {configMapRef: payment-api-identity}
      credentials: {secretRef: payment-api-identity}
```

The workload owner creates the ServiceAccount, ConfigMap and Secret; the operator never
creates or deletes them. Grant each by name in `workloadBinding.grants`
([secure deployment](secure-deployment.md#runtime-delivery-and-workload-identity)). Each
target needs the label `hanko.sh/runtime-target` (`metadata` for a ConfigMap, `credentials`
for a Secret) and these annotations with current UIDs (`kubectl get ... -o
jsonpath='{.metadata.uid}'`): `hanko.sh/runtime-application-namespace`,
`-application-name`, `-application-uid`, `-binding-name`, `-service-account`,
`-service-account-uid` (all prefixed `hanko.sh/runtime-`). The target namespace also needs
a Role for the operator's ServiceAccount, limited by `resourceNames`: `get` on the
ServiceAccount, `get` and `patch` on the ConfigMap and (unless metadata-only) the Secret.
A recreated ServiceAccount or application has a new UID and needs fresh annotations.

The ConfigMap receives `data.identity.json` (at most 16 KiB; protocol, clientID, endpoints,
credentials reference, `bindingRevision`; no credential) and the Secret only
`data.client_secret`. Overlap with legacy `clientSecretProjections` is rejected. Delivery
starts after the current generation is applied and read back; the two writes are not atomic,
so accept a new configuration only when both carry the same
`hanko.sh/runtime-binding-revision`. The operator never restarts workloads. Status is in
`status.runtimeBindings` and the `RuntimeBindings` condition.

| Reason | Action |
| --- | --- |
| `ApplicationNotReady`, `StaleSource` | Restore provider readiness; the last outputs remain |
| `WorkloadChanged` | Review the replacement ServiceAccount and reauthorize each target with its UID |
| `TargetNotAuthorized`, `TargetUnavailable` | Provision the exact targets and annotations |
| `OutputFailed`, `OutputConflict`, `TargetImmutable` | Fix target access or content; the retry keeps the revision |
| `CleanupConflict` | Review revoked consent or a replaced workload, then remove stale managed fields |

Removing a binding or deleting the application clears only managed keys. Remove bindings
before switching to Observe. For a login without a client secret see
[workload identity](workload-identity.md).

## Service-account OAuth scopes

`HankoServiceAccount.spec.scopes` lists existing native OpenID client scopes, resolved by
exact name in the realm. The operator never creates scope definitions: an administrator
creates a missing one and reviews its mappers, since a shared scope affects every client.

```yaml
spec:
  realmRef: example
  clientID: artifact-reader
  scopes: [basic, service_account, registry:oci:artifacts:read]
```

- Omitted: attachments are left unmanaged. An explicit list is the complete set of
  **default** scopes and removes every optional attachment; `scopes: []` removes all. To
  revoke, apply `[]` and confirm reconciliation before omitting the field.
- Include required native claim scopes (`basic`, `service_account`). Names: 1 to 128 ASCII
  letters, digits, `.`, `_`, `:` or `-`. A missing, ambiguous or non-OIDC scope blocks
  reconciliation.
- Only Secret authentication supports scopes: Kubernetes authentication and Secret fallback
  reject any list with `OAuthScopesAuthenticationUnsupported`.
- Reading needs `view-clients` or `manage-clients`; attaching needs `manage-clients`.
- Issued tokens stay valid until expiry. Before rolling back to an older operator, apply
  `[]` and wait for tokens to expire: older versions do not enforce declarations.

## Realm email

`spec.smtp` on a HankoRealm configures verification and password-reset mail; without it,
existing Keycloak mail settings are untouched.

```yaml
spec:
  smtp:
    host: smtp.example.com
    port: 587
    tls: StartTLS          # StartTLS (default), Implicit or None
    from: no-reply@example.com
    authentication:
      username: no-reply@example.com
      password:
        secretRef: {name: realm-smtp, key: password}
```

Omit `authentication` for an open relay; credentials require TLS. For OAuth2 replace
`password` with `oauth2` (`tokenURL`, `clientID`, `scope`, `clientSecret.secretRef`).
`secretRef` is read from the realm namespace and re-sent when the Secret changes (direct
Keycloak edits are not detected); `vaultKey` makes Keycloak read its own vault. Values are
never accepted inline. `EmailDeliveryReady=True` means Keycloak accepted the settings, not
that mail is delivered: send a test. `SMTPSecretUnavailable` means a missing or empty Secret.
