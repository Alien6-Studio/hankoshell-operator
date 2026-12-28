# ADR-008: Authenticate workloads without a stored secret

Status: Accepted

## Context

A static client secret has to be stored, delivered and rotated, and works for whoever copies
it. Kubernetes already issues short-lived tokens bound to a ServiceAccount.

## Decision

A workload can authenticate to Keycloak with its projected Kubernetes token. The operator
registers the cluster as an identity provider and binds the client to one approved
ServiceAccount UID; it never issues or stores workload tokens. Delegation between identities is
refused unless the bounded delegation extension is installed and selected, because stock
Keycloak does not enforce its limits.

## Consequences

- No client secret to rotate, but the workload must reread its token.
- Keycloak does not check the ServiceAccount UID: the operator disables the client when the
  approved account disappears, and tokens already issued stay valid until they expire.
- Setup: [workload identity](../workload-identity.md).
