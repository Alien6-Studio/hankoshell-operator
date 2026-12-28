# hankoShell Operator chart

Keep Keycloak realms, application sign-in, service accounts, roles and API access
in sync with your Kubernetes declarations. Deploy sign-in and email branding
created with Theme Studio.

## Service account access

Declare which OAuth access rights a service account receives. The operator
confirms those rights before delivering new or recovered credentials. Removing
a declared right prevents new tokens from requesting it; existing tokens retain
their rights until expiry. Upgrades from 1.2.0 preserve existing identities and
credentials. See the [service account guide](https://github.com/Alien6-Studio/hankoshell-operator/blob/main/docs/applications.md#service-account-oauth-scopes)
for declarations and upgrade guidance.
Machine-to-machine applications can also grant declared realm roles to their
service account with `serviceAccountRealmRoles`; this requires `manage-users`.

Chart **1.3.1** uses the published operator **1.3.1** image. See the
[chart release notes](https://github.com/Alien6-Studio/hankoshell-operator/blob/main/CHART_CHANGELOG.md)
for chart updates.

The APIs remain in **initial development**. All 17 `hanko.sh/v1alpha1` CRDs are
experimental and use `v1alpha1` for both serving and storage. See the [API inventory](https://github.com/Alien6-Studio/hankoshell-operator/blob/main/docs/operations.md#upgrade-and-rollback).

## Install

Prepare `operator-values.yaml` using the commented [values.yaml](values.yaml)
and the [installation guide](https://github.com/Alien6-Studio/hankoshell-operator/blob/main/docs/secure-deployment.md#install).
You need a reviewed operator image digest, a Keycloak HTTPS endpoint, a dedicated
credential Secret and exact Kubernetes API/provider egress destinations.
Use the [Keycloak permission model](https://github.com/Alien6-Studio/hankoshell-operator/blob/main/docs/keycloak-permissions.md)
to provision that credential. Keep credentials outside committed values.

Install a published chart from GHCR:

```sh
helm upgrade --install hankoshell-operator \
  oci://ghcr.io/alien6-studio/charts/hankoshell-operator --version 1.3.1 \
  --namespace auth --create-namespace \
  --values operator-values.yaml --wait --timeout 5m
```

For a source checkout, use `./charts/hankoshell-operator` instead of the OCI
reference and omit `--version`. The operator watches its release namespace.
Helm installs the CRDs on first
installation but **does not upgrade them**. Before updating an existing
installation, follow the [upgrade guidance](https://github.com/Alien6-Studio/hankoshell-operator/blob/main/docs/operations.md#upgrade-and-rollback).

## Configuration

| Values | Purpose |
| --- | --- |
| `image` | Operator repository, immutable digest and pull policy |
| `keycloak` | HTTPS endpoint, credential Secret and optional private CA |
| `sensitiveWrites` | Exact output Secret and managed Deployment names; empty defaults authorize no creation |
| `networkPolicy` | Exact API/provider egress; supply actual addresses, selectors and ports |
| `replicaCount`, `leaderElect` | Replicas and leader election; keep election enabled for shared reconciliation |
| `reconciliation` | Shared provider budget with 1–8 workers per supported IAM controller; default 1 |
| `metrics` | Opt-in metrics with mandatory mutual TLS; see the [metrics guide](https://github.com/Alien6-Studio/hankoshell-operator/blob/main/docs/operations.md#secure-metrics) |
| `hardening` | Optional AppArmor and user namespaces; baseline pod protections always apply |
| `hub`, `continuum` | Optional connected integrations and enterprise transport |
| `lifecycle`, `experimental` | Opt-in experimental capabilities |

`values.schema.json` validates common parameter types and bounds. Templates also
validate cross-field permissions, transport and security requirements. Configure
optional features using the [secure deployment guide](https://github.com/Alien6-Studio/hankoshell-operator/blob/main/docs/secure-deployment.md).
User namespaces additionally require Kubernetes >=1.36 and compatible Linux nodes
and runtimes. Controller concurrency is not a measured capacity recommendation.

## Compatibility

Exact qualification fixtures are listed below. Install current provider security
patches and review the [support window](https://github.com/Alien6-Studio/hankoshell-operator/blob/main/docs/secure-deployment.md#upgrade-and-rollback)
for the scope and limits of these results.

<!-- support-window:start -->
| Component | Exact qualification versions | Default |
| --- | --- | --- |
| kubernetes | `1.35.0`, `1.36.2`, `1.37.0` | `1.37.0` |
| keycloak | `26.7.5`, `26.8.4` | `26.8.4` |
<!-- support-window:end -->
