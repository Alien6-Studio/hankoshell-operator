# ADR-003: Run only signed images approved locally

Status: Accepted

## Context

The operator can start Jobs, update a managed Keycloak and update itself. A registry name or a
mutable tag does not say what will run, and comparing image names as text can be tricked by a
lookalike registry.

## Decision

Registry and repository are compared as parsed image references; an empty list denies
everything. Each image also needs an administrator approval for its exact digest, source
revision and purpose (`theme-builder`, `keycloak`, `database-backup` or `operator-update`), and
a valid Cosign signature checked when the workload is submitted. Successful checks are not
cached.

## Consequences

- An unreachable registry or signature service blocks new workloads.
- Withdrawing an approval prevents new workloads; it does not stop a running Pod.
- The approval policy belongs to administrators, and the
  [admission policy](../../config/security/operator-image-policy-admission.yaml) protects it.
