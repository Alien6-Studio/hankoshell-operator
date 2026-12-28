# ADR-002: Keep the Hub optional and pull its plans

Status: Accepted

## Context

A fleet needs central distribution, but a cluster must keep working alone and must not hand
its control to a remote service.

## Decision

The operator pulls from the Hub; the Hub never connects to the cluster. The Hub is disabled by
default. When a local trust root is configured, the operator accepts only Ed25519-signed plans
from publisher keys approved by a cluster administrator, for the exact tenant, cluster and
namespace, with an increasing sequence recorded before any write. The Hub cannot supply trust
roots or replace local approvals.

## Consequences

- Without a trust root, bundles carry only an HMAC derived from the Hub token: it proves
  integrity, not who published them.
- Once a signed plan is recorded, there is no fallback to HMAC. Going back means publishing a
  new signed plan with a higher sequence.
- Losing the Hub stops new plans, not local reconciliation.
- How to configure it: [signed fleet plans](../operations.md#signed-fleet-plans).
