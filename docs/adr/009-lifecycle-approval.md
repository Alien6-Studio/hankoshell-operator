# ADR-009: Keep lifecycle operations off and separately approved

Status: Accepted

## Context

Upgrading Keycloak, cloning a configuration or switching a database can break an identity
service, and permission to create a resource should not be enough to start one.

## Decision

`HankoOperation` and `HankoSnapshot` are experimental and disabled by default. Once enabled,
each request waits for an administrator approval bound to the exact request and instance. The
operator cannot approve its own requests.

## Consequences

- Changing the request invalidates the approval.
- There is no automatic rollback: a tested backup is the way back.
- Usage: [lifecycle operations](../secure-deployment.md#lifecycle-operations-experimental).
