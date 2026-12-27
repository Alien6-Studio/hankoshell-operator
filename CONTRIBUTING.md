# Contributing

Tooling layout and local artifacts: [tools/README.md](tools/README.md).

Use English for issues, pull requests, documentation and commit messages. Participation
follows [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Keep a pull request focused and describe
the problem, resulting behavior, validation and operational impact.

## Developer Certificate of Origin

Each contributor commit must carry a final `Signed-off-by: Name <email>` trailer matching
the commit's author name and email (comparison ignores email case), certifying the
[Developer Certificate of Origin 1.1](https://developercertificate.org/). Use
`git commit -s`; fix a missing sign-off with `git commit --amend -s` and preserve other
contributors' sign-offs and signatures. The sign-off is separate from the protected-branch
signature requirement, which authenticates the commit.

CI checks every commit in the PR range with `.github/scripts/check_dco.py`. Two exceptions
exist when the author trailer is absent: the `dependabot[bot]` author and the GitHub
`web-flow` committer, each only with GitHub API confirmation of the exact SHA, author and
committer and a `Verified` signature with reason `valid`. Other bots use sign-offs. To
reproduce the check locally:

```sh
python3 .github/scripts/check_dco.py --base "$base_sha" --head "$head_sha" \
  --repository Alien6-Studio/hankoshell-operator
```

Before a protected squash merge, maintainers must edit the squash message to keep the
contribution sign-offs and add a trailer matching the resulting squash author; check both
name and email.

## Local setup and hooks

Use Python 3.12, the reviewed Go toolchain and the pinned tools:

```sh
python3.12 -m venv .tools/venv && . .tools/venv/bin/activate
python -m pip install -r tools/requirements.txt
make install-tools
make hooks-check
python3 .tools/bin/hooks/pre-commit.pyz install   # optional client-side hook
```

If you use a shared `core.hooksPath`, run `make hooks-check` manually instead. CI remains
authoritative. `.pre-commit-config.yaml` pins hooks to immutable commit SHAs and
`versions.json` pins the runner and Gitleaks archives by SHA-256. Update them with
`python3 .tools/bin/hooks/pre-commit.pyz autoupdate --freeze`, review the upstream diff,
update `versions.json`, run `python3 -m tools.versions sync` and rerun the gates. Never
replace a SHA with a floating branch or tag.

## Validation

Run `make check arch lint generated-check vuln` with the pinned tools. `make check` includes
the coverage regression gate: update thresholds explicitly with supporting measurements,
never by accepting a failing run as the new baseline. The final OCI scan and the
nonpublishing release rehearsal are required CI checks; a source-only run is not release
qualification. `make qualification-help` lists the profiles.

Behavior changes need meaningful regression tests. Changes to CRDs, provider ownership,
deletion, adoption or authentication need migration and rollback notes. For API changes
follow the [upgrade and rollback rules](docs/operations.md#upgrade-and-rollback) and run
`make preflight` and the relevant conformance and admission tests. Use synthetic fixtures;
keep cluster identifiers, endpoints, kubeconfigs, credentials, tenant data and raw reports
out of the repository (local evidence belongs in the ignored `.tools/` directory).

Run `make licenses` after dependency updates and commit both `THIRD_PARTY_NOTICES` files
after reviewing the inventory.

The `v1alpha1` APIs remain experimental and in initial development. Keep source, chart and
build versions aligned with `versions.json`. Changes use protected, signed squash merges;
publication needs the complete qualification, independent release approval and a signed
annotated version tag on protected main, and stays blocked while the manifest status is
`development`.

Contributions are licensed under Apache-2.0. Report security issues using
[SECURITY.md](SECURITY.md).
