# ADR-001: Configure identity through a Kubernetes operator

Status: Accepted

## Context

Identity configuration done by hand in an administration console drifts, cannot be reviewed
and differs between environments. Cluster users already review and apply declarations.

## Decision

Kubernetes custom resources describe the intended state. The operator reconciles the identity
provider towards it and reports what it observed in `status`. Specs and statuses never hold
credential values. `Observe` mode and imports only read the provider.

## Consequences

- Changes are reviewable and drift is corrected, but convergence is eventual: one resource can
  succeed while another waits, and there is no transaction across resources.
- Kubernetes RBAC on the resources decides who can use the operator's provider authority.
- Import rules between packages are checked by [`.go-arch-lint.yml`](../../.go-arch-lint.yml).
