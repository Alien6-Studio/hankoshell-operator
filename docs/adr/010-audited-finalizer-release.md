# ADR-010: Release a stuck finalizer only with two people

Status: Accepted

## Context

A finalizer protects data that still has to be cleaned up in Keycloak. When cleanup can never
finish, removing it by hand leaves orphaned access and no trace.

## Decision

The release is a command-line tool for administrators, outside the operator. One person requests
it and another approves a short-lived plan for one exact object. Kubernetes admission policies
protect the request, the approval and the resulting record. The operator has no right to do it.

## Consequences

- It is slower than a patch, on purpose, and every operator replica must be stopped first.
- Provider state may remain orphaned: an administrator has to clean it up.
- Procedure: [audited finalizer release](../operations.md#audited-finalizer-release-last-resort).
