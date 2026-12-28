# ADR-007: Write only to objects the operator owns

Status: Accepted

## Context

The same Keycloak often holds objects created by hand or by other tools. Two objects with the
same name are not necessarily the same object, and taking over the wrong one can delete
someone's configuration.

## Decision

The operator marks what it creates with the UID of the declaring resource and never writes to
an unmarked object or one marked for another resource. Taking over an existing object needs an
administrator approval that names its exact provider ID, never its name alone.

## Consequences

- Adoption is a deliberate step, and a recreated object has to be approved again.
- Deletion stops while foreign references remain, so a finalizer can wait for an administrator.
- Procedure: [adopt an existing Keycloak](../existing-keycloak-adoption.md).
