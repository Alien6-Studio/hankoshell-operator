# ADR-005: Require verified HTTPS to Keycloak

Status: Accepted

## Context

Administrative credentials travel on this connection, and its URL comes from configuration or
from a custom resource.

## Decision

HTTPS with certificate and host name verification is the default, and there is no option to
skip verification. Plain HTTP needs an explicit process-wide opt-in that no custom resource can
grant, and the enterprise profile rejects it. URLs with credentials, a query or a fragment, and
literal cloud metadata addresses, are refused.

## Consequences

- A private certificate authority must be supplied explicitly.
- The address check is not a firewall and does not inspect DNS answers: restrict egress with a
  NetworkPolicy.
- Settings: [Keycloak transport](../secure-deployment.md#keycloak-transport).
