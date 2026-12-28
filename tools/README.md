# Tooling

Build, test and release helpers. The operator does not depend on them at runtime.

| Location | Purpose |
| --- | --- |
| `qualification/checks/` | Coverage, licenses, CRD and security contracts |
| `qualification/runners/` | Go and provider runners |
| `qualification/scenarios/` | Tests against an installed operator |
| `qualification/fixtures/`, `qualification/lib/` | Disposable providers and shared helpers |
| `qualification/config/` | Coverage floors, shards and contracts |
| `bootstrap/`, `versions.py` | Pinned build tools and version manifest |
| `release/` | Image scanning, signing, packaging and publication |
| `operations/` | Administrator commands for adoption and finalizer recovery |
| `olm/` | OperatorHub bundle generator |

`go test ./...`, `go vet ./...` and `helm lint` work without any of this. For
the rest, run from the repository root:

```sh
make check                         # format, vet, chart and coverage
make qualification-help            # available profiles and their inputs
make qualify PROFILE=keycloak KEYCLOAK_VERSION=26.8.4
```

The `installed` profile creates a disposable local cluster and needs a scanned
image archive with its evidence.

`.tools/` is ignored by Git: executables, caches and private reports go there.
Never commit kubeconfigs, credentials, real endpoints or raw reports.
