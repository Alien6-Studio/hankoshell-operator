# ADR-004: Never let the operator extend its own Keycloak rights

Status: Accepted

## Context

The operator needs an administrative identity in Keycloak. A broad one turns any mistake into
a full compromise, and an interrupted rotation can lock the operator out.

## Decision

Administrators create dedicated service accounts with the documented permissions. The operator
never grants itself a role; a refusal is reported. Rotation of its own credential is opt-in
(`spec.rotateAdminCredentials`). The new value is saved as pending in the Secret before it is
applied in Keycloak, and an audit receipt without the value is recorded.

## Consequences

- An administrator must act when a permission is missing.
- An interrupted rotation resumes from the pending value instead of losing access.
- Roles to assign: [Keycloak permissions](../keycloak-permissions.md).
