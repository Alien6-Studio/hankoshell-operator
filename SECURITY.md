# Security policy

See the [deployment requirements and trust model](docs/secure-deployment.md) for runtime
boundaries and response limits.

## Supported versions

Security fixes target the latest patch release in the latest published minor series, and its
matching Helm chart. Older minor series, prereleases, development builds and forks receive no
backports; there is no long-term support branch.

The generated table below defines the current exact qualification window. Review upstream
security patches before deployment; an end-of-life or provider-extended version receives no
additional project qualification.

The `v1alpha1` APIs remain experimental and in initial development, independently of the
operator's release version. Reports against `main` are welcome; the support policy applies to
artifacts available under GitHub Releases.

<!-- support-window:start -->
| Component | Exact qualification versions | Default |
| --- | --- | --- |
| kubernetes | `1.35.0`, `1.36.2`, `1.37.0` | `1.37.0` |
| keycloak | `26.7.5`, `26.8.4` | `26.8.4` |
<!-- support-window:end -->

## Final OCI image vulnerability gate

Source `govulncheck` is mandatory and is supplemented by a **Trivy 0.75.0** scan of the final
runtime image on **both linux/amd64 and linux/arm64**, covering OS packages and both
executables (`/hankoshell-operator` and `/usr/local/bin/cosign`, with their Go runtimes).
Scanner archives are pinned by SHA256 in [versions.json](versions.json). Scan failures, missing
inventory, unavailable databases (older than 48 hours) and mismatched architectures block
delivery; release evidence must be less than 24 hours old and match the source revision, policy
and image digest.

[The versioned policy](security/oci-vulnerability-policy.json) blocks known **UNKNOWN, HIGH
and CRITICAL vulnerabilities with an available fixed version** and reports all severities in
the JSON. Passing does not mean there are no unfixed, lower-severity or undiscovered
vulnerabilities, and the inventory scan does not establish reachability. Only HIGH findings can
receive a temporary exception (exact `cve`, `package`, `target`, `installed_version`,
`justification` and an `expires` date within 90 days); there are currently **no exceptions**.
CRITICAL fixes cannot be exempted.

The [OCI workflow](.github/workflows/oci-security.yml) scans digest-fixed views of the original
child manifests; the release reuses that immutable artifact without rebuilding. A
`staging-<run>-<attempt>` reference is explicitly non-release. The SemVer tag is assigned only
after scan, CI, signature, packaging and Continuum Attest verification. Publication requires a
GitHub-verified source commit and a verified signed annotated tag on protected main. A retry
restores the verified candidate by digest and rescans it under the current policy; GitHub
Release publication is a separate manual step.

Release assets include `oci-security.json`, both `trivy-*.json` reports and the reviewed
policy, with their hashes in the signed checksums. A SBOM is an inventory, a vulnerability
report a database-based evaluation, provenance a producer claim and a signature an identity
proof: none alone proves absence of vulnerabilities. The required release dry run never
publishes public packages, tags or releases and does not qualify production GitHub OIDC, the
signer or registry access.

## Report a vulnerability

Use GitHub's [private vulnerability reporting form](https://github.com/Alien6-Studio/hankoshell-operator/security/advisories/new).
If the form is unavailable, email [contact@alien6.com](mailto:contact@alien6.com)
with the subject `hankoShell Operator security report` to request a secure
reporting channel before sharing sensitive details. Do not disclose
vulnerabilities in public issues or discussions.

Include the affected version or revision, deployment configuration, impact,
reproduction steps and a minimal proof of concept using synthetic data.
Do not include live credentials, private keys or customer data.

## Response and coordinated disclosure

We aim to acknowledge reports within **2 business days**, provide an initial
assessment within **7 business days**, and update accepted reports at least
every **7 calendar days** until resolution. These are maintenance targets,
not a contractual response SLA.

Confirmed reports are prioritized by severity and exposure. We agree a fix,
mitigation and disclosure schedule with the reporter after triage; there is
no universal remediation deadline. We publish an advisory with affected and
fixed versions when a fix or mitigation is available, and credit reporters
with their consent. Please coordinate disclosure so users can apply it first.
