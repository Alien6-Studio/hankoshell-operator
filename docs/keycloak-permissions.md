# Keycloak administrative permissions

The Keycloak permissions the operator needs, verified against real Keycloak
**26.8.4 and 26.7.5** with `client_credentials`. Kubernetes permissions are in
[secure deployment](secure-deployment.md).

## Trust model

Anyone who may submit managed CRDs can use the operator's Keycloak authority. Keycloak
roles apply to a whole realm, not to Kubernetes namespaces; ownership markers prevent
accidents but do not contain a compromised operator. `manage-clients` can read and rotate
every client secret in its realm; `manage-realm` can change security policy, delete the
realm and manage organizations. Use separate realms and identities across trust boundaries.

The credential client authenticates in **master**; target-realm authority comes from the
**`<target-realm>-realm` client in master**. Never substitute master `admin` or the
`master-realm` roles. HTTP 200 on `GET /admin/realms/{realm}` is not proof of write authority.

## Dedicated service account

Create one confidential OIDC client in master per trust boundary: service accounts and
`client_credentials` on; standard flow, direct access grants, implicit flow and public mode
off; **Full Scope Allowed off**. Assign only the roles below to its service account and to
the client's permitted role scopes. From Keycloak **26.8.2** also add the `kc-admin-api`
client scope to its **default** scopes (also for readers and tenant connections), or the
Admin API answers 401.

Store the credential in a Kubernetes Secret: the chart uses `keycloak.url` and
`keycloak.credentialsSecret` (keys `client-id`, `client-secret`); an instance `spec.adminRef`
or tenant Secret uses `HANKO_KEYCLOAK_URL`, `HANKO_KC_CLIENT_ID`, `HANKO_KC_CLIENT_SECRET`.
The operator never elevates itself: a 403 is fixed by an administrator.

### Minimal profile for an existing Keycloak

Pre-provision the realm, then assign `<target-realm>-realm/manage-realm`, `manage-clients`
and `manage-events` for each authorized realm. This reconciles realm settings, applications,
roles, mappers, machine clients, their credentials and resource-server authorization. It
cannot create realms, change master, manage users, groups or brokers, or impersonate; it can
delete a managed realm and everything in it. Enabling stronger MFA can log out the whole
realm: grant `manage-users` for that transition or have an administrator do it first.

On 26.8.2 and later protocol mappers need `manage-realm` (in the profile); alternatively
set the realm attribute `allowedProtocolMapperTypesForClientAdministrators` to
`oidc-audience-mapper,oidc-hardcoded-claim-mapper,oidc-usermodel-attribute-mapper,oidc-usermodel-realm-role-mapper`
(every client administrator can then shape those claims).

### Permission matrix

| Capability | Keycloak permission |
| --- | --- |
| Realm settings, policies, realm roles and composites | `manage-realm` |
| Event/audit configuration | `manage-events` |
| Applications, client roles, mappers, machine clients, secret rotation | `manage-clients` (realm-role scope and, on 26.8.2, mapper writes also `manage-realm`) |
| `serviceAccountRealmRoles` | `manage-users` plus permission to map the role; only when used |
| Authorization services | `manage-clients` (referenced realm roles need `view-realm`) |
| Organization principals in permissions | `manage-clients` plus `view-users` |
| Identity providers, mappers, organization broker links | `manage-identity-providers` |
| Organization groups and role mappings | `manage-users` plus readable referenced roles |
| Native organizations | `manage-realm`, or `manage-organizations` |
| Read-only import and Observe | `view-realm`, `view-clients`, `view-identity-providers`; add `view-users`, `view-authorization`, `view-organizations` for those surfaces |
| Create realms | master `create-realm` (see below) |
| Harden master (`spec.hardenMasterRealm: true`) | `manage-realm` of **`master-realm`** |
| Rotate the operator's own credential (`spec.rotateAdminCredentials: true`) | `manage-clients` of **`master-realm`** |

The operator does not provision user passwords or memberships, impersonate users, send
email or manage administrative role bindings. A `HankoOperation` Clone also needs
`view-users` on its source identity. Target-scoped credentials cannot read the server
version, so `status.keycloakVersion` can be empty. **On 26.7.5 `view-clients` can read
client secrets**; from 26.8.2 that takes `manage-clients`.

## Workload identity credentials

[Workload identity](workload-identity.md) uses separate credentials, each with Full Scope
Allowed off:

| Credential | Roles on the target realm | Use |
| --- | --- | --- |
| Trust writer | `manage-identity-providers`, `view-realm` | Create, update, delete the trust |
| Trust observer | `view-identity-providers`, `view-realm` | Read it |
| Dependent reader | `view-clients` | Find clients that depend on the trust |
| Client writer | `manage-clients`, `view-realm` | Federated clients (`HankoServiceAccount`) |

`spec.writerRef`, `sourceRef` and `dependentReaderRef` select them; all must share
namespace, endpoint, CA and realm. Never add `manage-realm`, `manage-users`, `realm-admin`
or impersonation.

## Optional OAuth consent scopes

Declare the scope on the realm, then request it from the application:

```yaml
# HankoRealm.spec
oauthConsentScopes:
  - {name: report:read, consentText: Read reports, clientID: reporting-ui}
---
# HankoApplication.spec for reporting-ui
oauthConsent:
  required: true
  optionalScopes:
    - {name: report:read, consentText: Read reports}
```

The operator creates a consent-only definition, enables user consent, attaches the scope as
optional and sets `OAuthConsentReady`. A definition owned by another resource is a conflict.
Removing `oauthConsent` or the realm approval leaves consent and inert definitions in
Keycloak; revoke active grants separately.

## Organization principals

Principals in resource-server permissions need `view-users` besides `manage-clients`
(Observe: `view-clients`, `view-authorization`, `view-users`, `view-realm`); `query-groups`
is no substitute. Missing read authority gives `OrganizationReadUnavailable` and no writes.

```yaml
principals:
  - kind: organization
    ref: europe
    includeDescendants: true
```

`ref` is a HankoOrganization name in the same namespace and realm. Limits: 1,024
organizations per namespace, 128 groups per permission. The result is an **applied
snapshot**: revoking access takes a successful reconciliation and does not invalidate
issued tokens, so revoke in Keycloak during an incident.

## Application protocols

OIDC and SAML applications use only `manage-clients`. Realm-role scope writes also need
`manage-realm`, inbound broker mappers `manage-identity-providers`, `serviceAccountRealmRoles`
`manage-users` (otherwise `ServiceAccounts=False`). Public OIDC discovery and SAML metadata
need no Admin API role.

## Read-only and adoption identities

Use a separate identity with `view-*` roles for imports and Observe. `HankoImport` always
resolves `sourceRef`: an external-mode `HankoKeycloakInstance` whose AdminRef is a dedicated
read identity, never the writer pool.

| Inventory family | Read role |
| --- | --- |
| Realms, realm roles | `view-realm` |
| Clients, client roles, mappers | `view-clients` |
| Identity providers and mappers | `view-identity-providers` |
| Groups and role mappings | `view-users` |
| Native Organizations | `view-organizations` |
| Authorization services | `view-authorization` |

A failed family read yields incomplete coverage, never a false complete inventory. Writers
for [ownership acquisition](existing-keycloak-adoption.md) are separate from the reader:

| Resource | Reader | Writer |
| --- | --- | --- |
| Application, ServiceAccount | `view-realm`, `view-clients` | `view-realm`, `manage-clients` |
| ResourceServer | plus `view-authorization` | plus `manage-authorization` |
| Organization group and native root | `view-realm`, `view-users`, `view-organizations`, `view-identity-providers`, `view-clients` | `view-realm`, `manage-users`, `manage-organizations`, `view-identity-providers`, `view-clients` |
| Realm role | `view-realm` | `manage-realm` |

A `HankoRole` writer needs `manage-realm` on the target realm only, which can also change
its security and **delete the realm**: use a dedicated writer per realm.

## Creating realms (optional)

`create-realm` gives the creator **20 administrative client roles in each new realm**
(including user and organization management) and needs Full Scope Allowed. Prefer
provisioning realms out of band, or use a separate installation and remove `create-realm`
afterwards.

## Permissions not to grant

Never grant master `admin`, `realm-admin`, impersonation, roles on unrelated realms or
composites inheriting them. Do not grant `create-realm` for existing-realm installations;
avoid `create-client`, `query-*`, `view-events` and `manage-authorization` on the common
profile, and omit `manage-users` and `manage-identity-providers` unless used.

## Credential rotation

Rotate the operator's own master credential through an administrator or secret manager:
update the Secret, restart or reconcile, verify authentication, retire the old secret.
With `spec.rotateAdminCredentials: true` the operator rotates the master client secret
after `HANKO_KC_SA_MAX_AGE` (90 days by default); this needs master `manage-clients` and
audit delivery. Disabling it with a pending credential reports `RotationNotRequested`:
resolve it manually or re-enable. Rotation does not revoke issued tokens.

## Revocation and incident response

Disable the compromised client, revoke its sessions and roles, and verify a fresh token
cannot be issued. Stop the operator, restrict network access, preserve Keycloak admin
events and Kubernetes audit records, inspect every client and policy in the authorized
realms and rotate every secret the identity could read. Rolling back the operator does not
undo deleted realms or rotated secrets.

## Verify the configuration

In a disposable realm, authenticate as the operator client with `client_credentials` over
verified HTTPS, exercise realm, client and role updates, and check that master, unrelated
realms, user management, realm creation and impersonation are denied. Observe and import
must produce no writes in the admin events.

## Complete Admin API operation inventory

The gateway in [permissions.go](../internal/keycloak/permissions.go) rejects any
method or route not listed here and refuses redirects; a test compares this table
with the executable catalog. Placeholders match one escaped path segment and
`{path...}` is the group path. The only non-Admin call is
`POST /realms/master/protocol/openid-connect/token`.

<!-- admin-operation-contract:start -->
| Capability | Methods | Admin API path | Permission |
| --- | --- | --- | --- |
| discovery | GET | `/admin/serverinfo` | any administrative role; version visibility is version-dependent |
| realms | GET | `/admin/realms` | view-realm (each target; filtered representations) |
| realm-creation | POST | `/admin/realms` | master realm role create-realm; native creator grants |
| realms | GET | `/admin/realms/{realm}` | view-realm or manage-realm |
| realms | PUT,DELETE | `/admin/realms/{realm}` | manage-realm |
| sessions | POST | `/admin/realms/{realm}/logout-all` | manage-users |
| realm-policy | GET,PUT | `/admin/realms/{realm}/authentication/required-actions/CONFIGURE_TOTP` | view-realm / manage-realm |
| events | GET,PUT | `/admin/realms/{realm}/events/config` | view-events or manage-events / manage-events |
| realm-roles | GET,POST | `/admin/realms/{realm}/roles` | view-realm / manage-realm |
| realm-roles | GET,PUT,DELETE | `/admin/realms/{realm}/roles/{role}` | view-realm / manage-realm |
| realm-roles | GET,POST | `/admin/realms/{realm}/roles/{role}/composites` | view-realm / manage-realm |
| realm-roles | GET | `/admin/realms/{realm}/roles/{role}/composites/realm` | view-realm or manage-realm |
| role-cleanup-members | GET | `/admin/realms/{realm}/roles/{role}/users` | view-realm and view-users; retirement count only, max=101 |
| role-cleanup-members | GET | `/admin/realms/{realm}/roles/{role}/groups` | view-realm and view-users; retirement count only, max=101 |
| clients | GET,POST | `/admin/realms/{realm}/clients` | view-clients / manage-clients |
| clients | GET,PUT,DELETE | `/admin/realms/{realm}/clients/{client}` | view-clients / manage-clients |
| credentials | GET | `/admin/realms/{realm}/clients/{client}/client-secret` | 26.8.2+: manage-clients; 26.7.5: view-clients also exposes secrets |
| credentials | POST | `/admin/realms/{realm}/clients/{client}/client-secret` | manage-clients |
| client-roles | GET,POST | `/admin/realms/{realm}/clients/{client}/roles` | view-clients / manage-clients |
| client-roles | GET,PUT,DELETE | `/admin/realms/{realm}/clients/{client}/roles/{role}` | view-clients / manage-clients |
| client-roles | GET | `/admin/realms/{realm}/clients/{client}/roles/{role}/composites` | view-clients |
| client-scopes | GET,POST,DELETE | `/admin/realms/{realm}/clients/{client}/scope-mappings/realm` | view-clients / manage-clients and permission to map the realm role |
| oauth-client-scopes | GET | `/admin/realms/{realm}/default-default-client-scopes` | view-clients or manage-clients |
| oauth-client-scopes | GET | `/admin/realms/{realm}/default-optional-client-scopes` | view-clients or manage-clients |
| oauth-client-scopes | POST | `/admin/realms/{realm}/client-scopes` | manage-clients |
| oauth-client-scopes | GET | `/admin/realms/{realm}/client-scopes/{scope}/protocol-mappers/models` | view-clients or manage-clients |
| oauth-client-scopes | GET | `/admin/realms/{realm}/client-scopes/{scope}/scope-mappings` | view-clients or manage-clients |
| oauth-client-scopes | GET | `/admin/realms/{realm}/client-scopes` | view-clients or manage-clients |
| oauth-client-scopes | GET | `/admin/realms/{realm}/client-scopes/{scope}` | view-clients or manage-clients |
| oauth-client-scopes | GET | `/admin/realms/{realm}/clients/{client}/default-client-scopes` | view-clients or manage-clients |
| oauth-client-scopes | GET | `/admin/realms/{realm}/clients/{client}/optional-client-scopes` | view-clients or manage-clients |
| oauth-client-scopes | PUT,DELETE | `/admin/realms/{realm}/clients/{client}/default-client-scopes/{scope}` | manage-clients |
| oauth-client-scopes | PUT,DELETE | `/admin/realms/{realm}/clients/{client}/optional-client-scopes/{scope}` | manage-clients |
| protocol-mappers | GET,POST | `/admin/realms/{realm}/clients/{client}/protocol-mappers/models` | view-clients / manage-clients; 26.8.2+ writes: also manage-realm or a realm-delegated mapper type |
| protocol-mappers | PUT,DELETE | `/admin/realms/{realm}/clients/{client}/protocol-mappers/models/{mapper}` | manage-clients; 26.8.2+: also manage-realm or a realm-delegated mapper type |
| identity-providers | GET,POST | `/admin/realms/{realm}/identity-provider/instances` | view-identity-providers / manage-identity-providers |
| identity-providers | GET | `/admin/realms/{realm}/identity-provider/instances/{alias}` | view-identity-providers or manage-identity-providers |
| workload-trust-flow | GET | `/admin/realms/{realm}/authentication/flows` | view-realm |
| workload-trust-flow | GET | `/admin/realms/{realm}/authentication/flows/{alias}/executions` | view-realm |
| identity-providers | PUT,DELETE | `/admin/realms/{realm}/identity-provider/instances/{alias}` | manage-identity-providers |
| identity-provider-mappers | GET,POST | `/admin/realms/{realm}/identity-provider/instances/{alias}/mappers` | view-identity-providers / manage-identity-providers |
| identity-provider-mappers | PUT,DELETE | `/admin/realms/{realm}/identity-provider/instances/{alias}/mappers/{mapper}` | manage-identity-providers |
| groups | GET | `/admin/realms/{realm}/group-by-path/{path...}` | view-users or manage-users |
| groups | GET,POST | `/admin/realms/{realm}/groups` | view-users / manage-users |
| groups | GET,PUT,DELETE | `/admin/realms/{realm}/groups/{group}` | view-users / manage-users |
| group-cleanup-members | GET | `/admin/realms/{realm}/groups/{group}/members` | view-users or manage-users; cleanup count only, max=1 or max=101 |
| groups | GET,POST | `/admin/realms/{realm}/groups/{group}/children` | view-users / manage-users |
| group-roles | GET | `/admin/realms/{realm}/groups/{group}/role-mappings` | view-users |
| group-roles | GET,POST | `/admin/realms/{realm}/groups/{group}/role-mappings/realm` | view-users / manage-users and permission to map the realm role |
| group-roles | GET,POST | `/admin/realms/{realm}/groups/{group}/role-mappings/clients/{client}` | view-users / manage-users and permission to map the client role |
| organizations | GET,POST | `/admin/realms/{realm}/organizations` | view-organizations / manage-organizations or manage-realm |
| organizations | GET,PUT,DELETE | `/admin/realms/{realm}/organizations/{organization}` | view-organizations / manage-organizations or manage-realm |
| organization-cleanup-members | GET | `/admin/realms/{realm}/organizations/{organization}/members` | view-organizations or manage-organizations; cleanup existence only, max=1 |
| organization-idps | GET,POST | `/admin/realms/{realm}/organizations/{organization}/identity-providers` | view-organizations / manage-organizations (or manage-realm) and manage-identity-providers |
| organization-idps | DELETE | `/admin/realms/{realm}/organizations/{organization}/identity-providers/{alias}` | manage-organizations (or manage-realm) and manage-identity-providers |
| authorization | GET,POST | `/admin/realms/{realm}/clients/{client}/authz/resource-server/scope` | view-authorization / manage-authorization or manage-clients |
| authorization | GET,PUT,DELETE | `/admin/realms/{realm}/clients/{client}/authz/resource-server/scope/{object}` | view-authorization / manage-authorization or manage-clients |
| authorization | GET,POST | `/admin/realms/{realm}/clients/{client}/authz/resource-server/resource` | view-authorization / manage-authorization or manage-clients |
| authorization | GET,PUT,DELETE | `/admin/realms/{realm}/clients/{client}/authz/resource-server/resource/{object}` | view-authorization / manage-authorization or manage-clients |
| authorization | GET | `/admin/realms/{realm}/clients/{client}/authz/resource-server/policy/{object}/associatedPolicies` | view-authorization or manage-authorization or manage-clients |
| authorization | GET | `/admin/realms/{realm}/clients/{client}/authz/resource-server/policy` | view-authorization or manage-authorization or manage-clients |
| authorization | GET,POST | `/admin/realms/{realm}/clients/{client}/authz/resource-server/policy/role` | view-authorization / manage-authorization or manage-clients |
| authorization | GET,POST | `/admin/realms/{realm}/clients/{client}/authz/resource-server/policy/client` | view-authorization / manage-authorization or manage-clients |
| organization-authorization | GET,POST | `/admin/realms/{realm}/clients/{client}/authz/resource-server/policy/group` | view-authorization / manage-authorization or manage-clients; strict group resolution additionally requires view-users |
| organization-authorization | GET,PUT | `/admin/realms/{realm}/clients/{client}/authz/resource-server/policy/group/{object}` | view-authorization / manage-authorization or manage-clients |
| authorization | GET,PUT | `/admin/realms/{realm}/clients/{client}/authz/resource-server/policy/role/{object}` | view-authorization / manage-authorization or manage-clients |
| authorization | GET,PUT | `/admin/realms/{realm}/clients/{client}/authz/resource-server/policy/client/{object}` | view-authorization / manage-authorization or manage-clients |
| authorization | DELETE | `/admin/realms/{realm}/clients/{client}/authz/resource-server/policy/{object}` | manage-authorization or manage-clients |
| authorization | GET | `/admin/realms/{realm}/clients/{client}/authz/resource-server/permission` | view-authorization or manage-authorization or manage-clients |
| authorization | GET,POST | `/admin/realms/{realm}/clients/{client}/authz/resource-server/permission/scope` | view-authorization / manage-authorization or manage-clients |
| authorization | GET,PUT | `/admin/realms/{realm}/clients/{client}/authz/resource-server/permission/scope/{object}` | view-authorization / manage-authorization or manage-clients |
| authorization-native-dependencies | GET | `/admin/realms/{realm}/clients/{client}/authz/resource-server/permission/resource` | view-authorization or manage-authorization or manage-clients |
| authorization | DELETE | `/admin/realms/{realm}/clients/{client}/authz/resource-server/permission/{object}` | manage-authorization or manage-clients |
| bounded-delegation | GET | `/admin/realms/{realm}/clients/{client}/service-account-user` | view-clients and view-users; UID-verified software client only |
| bounded-delegation | GET | `/admin/realms/{realm}/users/{user}/role-mappings/realm/composite` | view-users; verified software service-account ID only |
| bounded-delegation | GET | `/admin/realms/{realm}/users/{user}/groups` | view-users; verified software service-account ID only, max=129 |
| service-account-roles | GET,POST,DELETE | `/admin/realms/{realm}/users/{user}/role-mappings/realm` | view-users / manage-users and permission to map the realm role; service account of the owned m2m client only |
<!-- admin-operation-contract:end -->
