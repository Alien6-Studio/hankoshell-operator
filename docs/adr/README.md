# Architecture decisions

The choices that shape the operator: why it works this way and what that costs. The guides say
how to use it.

| Record | Decision |
| --- | --- |
| [ADR-001](001-kubernetes-operator.md) | Configure identity through a Kubernetes operator |
| [ADR-002](002-optional-hub.md) | Keep the Hub optional and pull its plans |
| [ADR-003](003-signed-image-approvals.md) | Run only signed images approved locally |
| [ADR-004](004-administrative-credentials.md) | Never let the operator extend its own Keycloak rights |
| [ADR-005](005-keycloak-transport.md) | Require verified HTTPS to Keycloak |
| [ADR-006](006-provider-neutral-authorization.md) | Model authorization independently of the provider |
| [ADR-007](007-explicit-ownership.md) | Write only to objects the operator owns |
| [ADR-008](008-workload-identity.md) | Authenticate workloads without a stored secret |
| [ADR-009](009-lifecycle-approval.md) | Keep lifecycle operations off and separately approved |
| [ADR-010](010-audited-finalizer-release.md) | Release a stuck finalizer only with two people |

A new decision takes the next number and keeps the same three sections, on one page. When a
decision is replaced, keep its record and link it to the new one.
