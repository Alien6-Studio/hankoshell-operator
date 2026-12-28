# ADR-006: Model authorization independently of the provider

Status: Accepted

## Context

Exposing Keycloak's authorization objects directly would tie every declaration to Keycloak.
Hiding the differences between providers would silently weaken permissions.

## Decision

Declarations describe resources, scopes, permissions and principals. A provider driver
translates them and announces what it supports. A declaration that the driver cannot express
exactly is refused before any write.

## Consequences

- Domain code does not depend on a provider's client.
- Some valid declarations are refused by a given provider rather than approximated.
- Keycloak is the only provider implemented for production.
