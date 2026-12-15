"""Resume a verified delivery without replacing versioned OCI content or assets."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from tools.qualification.checks import release_contract as contract
from tools.release import attest_release as attest

CHECKPOINT_JSON = "checkpoint.json"
IMAGE_TAR = "image.tar"
DELIVERY_TAR = "delivery.tar"
ATTEST_YAML = "attest.yaml"
APPLICATION_OCTET_STREAM = "application/octet-stream"
ARTIFACTHUB_REPO_YML = "artifacthub-repo.yml"


ROOT = Path(__file__).resolve().parents[2]


REPOSITORY = "Alien6-Studio/hankoshell-operator"
IMAGE = contract.metadata.IMAGE
CHART = "ghcr.io/alien6-studio/charts/hankoshell-operator"
MAX_CHECKPOINT = 2 * 1024**3


def run(command, **kwargs):
    result = subprocess.run([str(value) for value in command], capture_output=True, timeout=600, **kwargs)
    if result.returncode:
        # Tool output can include credentials. Do not echo it into Actions logs.
        raise RuntimeError(f"{Path(str(command[0])).name} {command[1]} failed")
    return result.stdout.decode().strip()


class Registry:
    def __init__(self, oras, helm, *, plain_http=False):
        self.oras, self.helm = oras, helm
        # Only the isolated system-test registry uses cleartext, never production.
        self.flags = ["--plain-http"] if plain_http else []

    def resolve(self, reference):
        result = subprocess.run([str(self.oras), "resolve", *self.flags, reference], capture_output=True, timeout=120)
        if result.returncode:
            # Treat only an explicit registry MANIFEST_UNKNOWN / HTTP 404 as absence.
            # Authentication, TLS, network and throttling errors must stop publication.
            missing = ("Error response from registry: failed to resolve digest: " + reference + ": not found").encode()
            if result.stderr.strip() == missing:
                return None
            raise RuntimeError("Registry lookup failed; absence was not established")
        digest = result.stdout.decode().strip()
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise ValueError("Invalid registry digest")
        return digest

    def pull(self, reference, output):
        run([self.oras, "pull", *self.flags, reference, "--output", output])

    def push_file(self, reference, path, media_type, config=None):
        command = [self.oras, "push", *self.flags, reference]
        if config:
            command += ["--config", config]
        command += [path.name + ":" + media_type]
        run(command, cwd=path.parent)

    def tag(self, reference, version):
        run([self.oras, "tag", *self.flags, reference, version])

    def push_chart(self, path, chart):
        run([self.helm, "push", path, "oci://" + chart.rsplit("/", 1)[0], *self.flags])

    def file_matches(self, reference, digest, expected):
        repository = reference.rsplit(":", 1)[0]
        manifest = json.loads(run([self.oras, "manifest", "fetch", *self.flags, repository + "@" + digest]))
        layers = manifest.get("layers", [])
        chart = expected.suffix == ".tgz"
        media_type = "application/vnd.cncf.helm.chart.content.v1.tar+gzip" if chart else "application/vnd.cncf.artifacthub.repository-metadata.layer.v1.yaml"
        if (len(layers) != 1 or layers[0]["mediaType"] != media_type or layers[0]["size"] != expected.stat().st_size
                or layers[0]["digest"] != "sha256:" + contract.security.sha256(expected)):
            return False
        with tempfile.TemporaryDirectory() as temp:
            payload = Path(temp) / "payload"
            run([self.oras, "blob", "fetch", *self.flags, repository + "@" + layers[0]["digest"], "--output", payload])
            if payload.read_bytes() != expected.read_bytes():
                return False
            if chart:
                if manifest["config"]["mediaType"] != "application/vnd.cncf.helm.config.v1+json":
                    return False
                run([self.oras, "blob", "fetch", *self.flags, repository + "@" + manifest["config"]["digest"], "--output", payload])
                metadata = json.loads(payload.read_text())
                expected_metadata = contract.metadata.chart_metadata(expected)
                if any(metadata.get(key) != expected_metadata.get(key) for key in ("name", "version", "appVersion")):
                    return False
            elif (manifest["config"]["mediaType"] != "application/vnd.cncf.artifacthub.config.v1+yaml"
                  or manifest["config"]["size"] != 0
                  or manifest["config"]["digest"] != "sha256:" + hashlib.sha256(b"").hexdigest()):
                return False
        return True


def hashes(root):
    result = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or (not path.is_dir() and not path.is_file()):
            raise ValueError("Unexpected delivery filesystem entry")
        if path.is_file() and path.name != CHECKPOINT_JSON:
            result[path.relative_to(root).as_posix()] = contract.security.sha256(path)
    return result


def checkpoint(root, version, revision, image):
    contract.check(version)
    if not re.fullmatch(r"[0-9a-f]{40}", revision) or not re.fullmatch(re.escape(IMAGE) + r"@sha256:[0-9a-f]{64}", image):
        raise ValueError("Unexpected delivery identity")
    return {"schema": 1, "version": version, "revision": revision, "image": image,
            "files": hashes(root)}


def verify_checkpoint(root, version, revision):
    record = json.loads((root / CHECKPOINT_JSON).read_text())
    if record != checkpoint(root, version, revision, record["image"]):
        raise ValueError("Release checkpoint content or identity changed")
    expected = {IMAGE_TAR} | {"dist/" + name for name in attest.delivery_files(
        root / "dist", version, revision, record["image"], fresh_scan=False)} | {
        "release-evidence/attest-verification.json", "release-evidence/hankoshell-operator-attest.tar.gz"}
    if set(record["files"]) != expected:
        raise ValueError("Unexpected checkpoint artifacts")
    contract.security.verify(root / "dist", revision, version, record["image"].split("@")[1],
                             root / IMAGE_TAR, fresh=False)
    return record


def extract(archive, output):
    if output.exists():
        raise ValueError("Checkpoint extraction requires fresh output")
    with tarfile.open(archive) as package:
        members = package.getmembers()
        names = set()
        for member in members:
            path = Path(member.name)
            if (not member.isfile() or path.as_posix() != member.name or path.is_absolute() or ".." in path.parts
                    or member.name in names or member.size > MAX_CHECKPOINT):
                raise ValueError("Unsafe checkpoint archive")
            names.add(member.name)
        if sum(member.size for member in members) > MAX_CHECKPOINT:
            raise ValueError("Checkpoint archive exceeds the size budget")
        output.mkdir(parents=True)
        package.extractall(output, filter="data")


def restore(registry, reference, output, version, revision):
    digest = registry.resolve(reference)
    if digest is None:
        return None
    with tempfile.TemporaryDirectory() as temp:
        downloaded = Path(temp)
        # Resolve once, then pull by immutable digest, never by a moving tag.
        repository = reference.split("@", 1)[0] if "@" in reference else reference.rsplit(":", 1)[0]
        registry.pull(repository + "@" + digest, downloaded)
        if {path.name for path in downloaded.iterdir()} != {DELIVERY_TAR}:
            raise ValueError("Unexpected checkpoint OCI layers")
        extract(downloaded / DELIVERY_TAR, output)
    return verify_checkpoint(output, version, revision)


def save(registry, reference, root, version, revision, image):
    record = checkpoint(root, version, revision, image)
    (root / CHECKPOINT_JSON).write_text(json.dumps(record, sort_keys=True, indent=2) + "\n")
    verify_checkpoint(root, version, revision)
    # Workflow concurrency serializes cooperating releases. Never overwrite an
    # already committed candidate, including after a lost push acknowledgement.
    with tempfile.TemporaryDirectory() as temp:
        existing = restore(registry, reference, Path(temp) / "existing", version, revision)
        if existing is not None:
            if existing != record:
                raise ValueError("Another delivery is already committed for this version")
            return
        archive = Path(temp) / DELIVERY_TAR
        with tarfile.open(archive, "w") as package:
            for name in [CHECKPOINT_JSON, *sorted(record["files"])]:
                package.add(root / name, arcname=name, recursive=False)
        registry.push_file(reference, archive, "application/vnd.hankoshell.release.checkpoint.v1.tar")
        stored = restore(registry, reference, Path(temp) / "stored", version, revision)
        if stored != record:
            raise ValueError("Stored delivery checkpoint differs")


def verify_attest(root, tool, config):
    attest.validate_public_identity(config, tool)
    record = verify_checkpoint(root, contract.VERSION, json.loads((root / CHECKPOINT_JSON).read_text())["revision"])
    if (root / "dist" / attest.PUBLIC_KEY_FILE).read_text() != attest.public_key_pem(config["PUBLIC_KEY"]):
        raise ValueError("Checkpoint signer is not the configured trusted Attest signer")
    with tempfile.TemporaryDirectory() as temp:
        workspace = Path(temp) / "workspace"
        # The delivery evidence tar contains directories as well as files.
        with tarfile.open(root / "release-evidence/hankoshell-operator-attest.tar.gz") as package:
            members = package.getmembers()
            allowed = {ATTEST_YAML, "receipt.yaml", "delivery", "delivery/manifest.json"} | {
                "delivery/" + path.name for path in (root / "dist").iterdir()}
            if {member.name for member in members} != allowed:
                raise ValueError("Unexpected files or private material in the Attest workspace")
            if any(not (m.isdir() or m.isfile()) or Path(m.name).is_absolute() or ".." in Path(m.name).parts for m in members):
                raise ValueError("Unsafe Attest workspace")
            if sum(m.size for m in members) > 64 * 1024**2 or len({m.name for m in members}) != len(members):
                raise ValueError("Invalid Attest workspace size or duplicate entries")
            package.extractall(workspace, filter="data")
        if (workspace / ATTEST_YAML).read_bytes() != (ROOT / ATTEST_YAML).read_bytes():
            raise ValueError("Checkpoint uses a different Attest verification pipeline")
        delivery = workspace / "delivery"
        if {path.name for path in delivery.iterdir()} != {path.name for path in (root / "dist").iterdir()} | {"manifest.json"}:
            raise ValueError("Unexpected Attest delivery artifacts")
        for path in (root / "dist").iterdir():
            if (delivery / path.name).read_bytes() != path.read_bytes():
                raise ValueError("Attest receipt does not bind the restored distribution")
        manifest = json.loads((delivery / "manifest.json").read_text())
        if manifest.get("repository") != REPOSITORY or manifest.get("scope") != "verified-release-delivery; build not supervised by Attest":
            raise ValueError("Unexpected Attest repository or evidence scope")
        if any(manifest[key] != record[field] for key, field in (("source_revision", "revision"), ("image", "image"), ("version", "version"))):
            raise ValueError("Attest manifest identity differs")
        trust = workspace / ".attest/trust"
        (trust / "tsa").mkdir(parents=True)
        (trust / f'{config["KEY_ID"]}.pub').write_text(attest.public_key_pem(config["PUBLIC_KEY"]))
        (trust / "trust.toml").write_text('version = 1\n\n[[key]]\n' + f'id = "{config["KEY_ID"]}"\nname = "hankoShell Operator release"\nstatus = "trusted"\n')
        (trust / "tsa/issuer.crt").write_text(config["TSA_CERTIFICATE"])
        receipt = workspace / "receipt.yaml"
        verdict = json.loads(run([tool, "verify", receipt, "--recompute", "--workspace", workspace,
                                  "--trust-store", trust, "--offline", "--require", attest.REQUIRED, "--format", "json"]))
        attest.validate_verdict(verdict, config["PUBLIC_KEY"], receipt)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def check_destination(url):
    endpoint = urlsplit(url)
    if (endpoint.scheme != "https" or endpoint.hostname not in ("api.github.com", "uploads.github.com")
            or endpoint.username or endpoint.password or endpoint.fragment or endpoint.port not in (None, 443)):
        raise ValueError("Unexpected GitHub credential destination")


def fetch_redirect(location, budget):
    redirect = urlsplit(location)
    if redirect.scheme != "https" or redirect.username or redirect.password or redirect.fragment:
        raise ValueError("Unsafe release asset redirect")
    with build_opener(NoRedirect()).open(location, timeout=120) as response:
        body = response.read(budget + 1)
    if len(body) > budget:
        raise ValueError("GitHub asset exceeds the size budget")
    return body


class GitHub:
    def __init__(self, token, api="https://api.github.com"):
        self.token, self.api = token, api

    def request(self, method, path, data=None, content_type="application/json"):
        url = path if path.startswith("https://") else self.api + path
        check_destination(url)
        # Never follow redirects carrying the administrative GitHub credential.
        # Asset verification uses its API endpoint with Accept: octet-stream;
        # the redirect is fetched separately, without the Authorization header.
        headers = {"Authorization": "Bearer " + self.token, "Accept": "application/vnd.github+json",
                   "X-GitHub-Api-Version": "2022-11-28", "Content-Type": content_type}
        if content_type == APPLICATION_OCTET_STREAM and method == "GET":
            headers["Accept"] = content_type
        budget = 64 * 1024**2 if headers["Accept"] == APPLICATION_OCTET_STREAM else 1024**2
        request = Request(url, data=data, headers=headers, method=method)
        try:
            response = build_opener(NoRedirect()).open(request, timeout=120)
        except HTTPError as error:
            if method == "GET" and error.code == 404:
                return None
            if method == "GET" and error.code == 302 and headers["Accept"] == APPLICATION_OCTET_STREAM:
                return fetch_redirect(error.headers["Location"], budget)
            raise RuntimeError("GitHub API request failed") from None
        with response:
            body = response.read(budget + 1)
        if len(body) > budget:
            raise ValueError("GitHub API response exceeds the size budget")
        if headers["Accept"] == APPLICATION_OCTET_STREAM:
            return body
        return json.loads(body) if body else None

    def release(self, tag):
        contract.versioning.from_tag(tag)
        return self.request("GET", f"/repos/{REPOSITORY}/releases/tags/{quote(tag, safe='')}")

    def assets(self, release):
        result = []
        page = 1
        while True:
            chunk = self.request("GET", f'/repos/{REPOSITORY}/releases/{release["id"]}/assets?per_page=100&page={page}')
            result.extend(chunk)
            if len(chunk) < 100:
                return result
            page += 1
            if page > 10:
                raise ValueError("Unexpected release asset count")

    def asset(self, asset):
        return self.request("GET", f'/repos/{REPOSITORY}/releases/assets/{asset["id"]}', content_type=APPLICATION_OCTET_STREAM)

    def create(self, tag, revision, notes):
        version = contract.versioning.from_tag(tag)
        contract.versioning.require_production(version)
        payload = {"tag_name": tag, "target_commitish": revision, "name": "v" + version,
                   "body": notes, "draft": True, "prerelease": False}
        return self.request("POST", f"/repos/{REPOSITORY}/releases", json.dumps(payload).encode())

    def upload(self, release, path):
        from urllib.parse import quote
        url = release["upload_url"].split("{")[0] + "?name=" + quote(path.name)
        self.request("POST", url, path.read_bytes(), APPLICATION_OCTET_STREAM)

    def delete_incomplete(self, release, asset):
        if not release["draft"] or asset.get("state") != "starter" or asset.get("size") != 0:
            raise ValueError("Only an empty failed-upload placeholder in a draft may be deleted")
        self.request("DELETE", f'/repos/{REPOSITORY}/releases/assets/{asset["id"]}')


def matching_file(registry, reference, expected):
    digest = registry.resolve(reference)
    if digest is None:
        return False
    if not registry.file_matches(reference, digest, expected):
        raise ValueError("Existing OCI artifact differs; versioned content must not be replaced")
    return True


class NonpublishableGitHubFixture:
    """Marker for in-memory rehearsal storage; never a credentialed GitHub client."""


def rehearse_promotion(registry, github, root, *, image_repository, chart_repository, fresh_evidence):
    # Rehearsals share retry logic, but cannot target GHCR or a real GitHub API.
    if (not isinstance(github, NonpublishableGitHubFixture) or isinstance(github, GitHub)
            or registry.flags != ["--plain-http"]
            or not all(re.fullmatch(r"(?a)127\.0\.0\.1:\d+/[a-z0-9/-]+", value)
                       for value in (image_repository, chart_repository))
            or image_repository.split("/")[0] != chart_repository.split("/")[0]):
        raise ValueError("Nonpublishable rehearsal requires loopback registry and in-memory GitHub storage")
    return _promote(registry, github, root, image_repository=image_repository,
                    chart_repository=chart_repository, fresh_evidence=fresh_evidence)


def promote(registry, github, root, *, image_repository=IMAGE, chart_repository=CHART, fresh_evidence=None):
    contract.versioning.require_production(contract.VERSION)
    return _promote(registry, github, root, image_repository=image_repository,
                    chart_repository=chart_repository, fresh_evidence=fresh_evidence)


def check_release_metadata(release, tag, revision, version):
    if (release["tag_name"] != tag or release["target_commitish"] != revision or release["name"] != "v" + version
            or release["body"] != contract.notes(version) or release["prerelease"] is not ("-" in version)):
        raise ValueError("Existing release metadata differs")


def classify_release_assets(github, release, files, existing_assets, incomplete_assets):
    for asset in github.assets(release):
        if asset["name"] not in files or asset["name"] in existing_assets or asset["name"] in incomplete_assets:
            raise ValueError("Unexpected release asset")
        if release["draft"] and asset.get("state") == "starter" and asset.get("size") == 0:
            incomplete_assets[asset["name"]] = asset
            continue
        if asset.get("state") != "uploaded" or asset.get("size") != files[asset["name"]].stat().st_size:
            raise ValueError("Existing release asset is incomplete or has a conflicting size")
        if hashlib.sha256(github.asset(asset)).hexdigest() != contract.security.sha256(files[asset["name"]]):
            raise ValueError("Existing release asset differs")
        existing_assets[asset["name"]] = asset


def publish_chart(registry, chart, chart_repository, chart_tag):
    registry.push_chart(chart, chart_repository)
    if not matching_file(registry, chart_tag, chart):
        raise ValueError("Chart publication was not acknowledged")


def publish_catalog_metadata(registry, metadata_tag, path):
    registry.push_file(metadata_tag, path,
        "application/vnd.cncf.artifacthub.repository-metadata.layer.v1.yaml",
        "/dev/null:application/vnd.cncf.artifacthub.config.v1+yaml")
    if not matching_file(registry, metadata_tag, path):
        raise ValueError("Catalog metadata publication was not acknowledged")


def upload_release_assets(github, release, files, existing_assets, incomplete_assets):
    for name, path in sorted(files.items()):
        if name in incomplete_assets:
            # GitHub documents this empty starter state after a failed upload.
            # No complete asset is ever deleted or clobbered. A lost DELETE
            # acknowledgement is recovered by absence on the next preflight.
            github.delete_incomplete(release, incomplete_assets[name])
        if name not in existing_assets:
            github.upload(release, path)
    # Read back all assets; a lost acknowledgement is recoverable on retry.
    assets = github.assets(release)
    if {asset["name"] for asset in assets} != set(files) or len(assets) != len(files):
        raise ValueError("Incomplete release assets")
    if any(hashlib.sha256(github.asset(asset)).hexdigest() != contract.security.sha256(files[asset["name"]]) for asset in assets):
        raise ValueError("Release asset upload changed content")


def _promote(registry, github, root, *, image_repository, chart_repository, fresh_evidence):
    record = verify_checkpoint(root, contract.VERSION, json.loads((root / CHECKPOINT_JSON).read_text())["revision"])
    # A historical signed report is not a current security gate. Every attempt
    # must also pass a fresh scan of the committed archive under today's policy.
    digest = record["image"].split("@")[1]
    contract.security.verify(fresh_evidence or root.parent / "fresh-scan", record["revision"], record["version"], digest, root / IMAGE_TAR)
    version, dist = record["version"], root / "dist"
    tag = contract.versioning.public_tag(version)
    chart = contract.metadata.chart_file(dist, version)
    chart_version = contract.metadata.chart_metadata(chart)["version"]
    image_tag, chart_tag = image_repository + ":" + version, chart_repository + ":" + chart_version
    metadata_tag = chart_repository + ":artifacthub.io"
    files = {path.name: path for directory in (dist, root / "release-evidence") for path in directory.iterdir()}
    # Complete preflight before the first publication write. An existing,
    # conflicting artifact or release is an error, not permission to overwrite.
    existing_image = registry.resolve(image_tag)
    if existing_image not in (None, digest):
        raise ValueError("Existing versioned image has a different digest")
    chart_exists = matching_file(registry, chart_tag, chart)
    metadata_exists = matching_file(registry, metadata_tag, dist / ARTIFACTHUB_REPO_YML)
    release = github.release(tag)
    existing_assets = {}
    incomplete_assets = {}
    if release:
        check_release_metadata(release, tag, record["revision"], version)
        classify_release_assets(github, release, files, existing_assets, incomplete_assets)
        if not release["draft"]:
            if set(existing_assets) != set(files) or not (existing_image and chart_exists and metadata_exists):
                raise ValueError("A published release is incomplete; automatic mutation is forbidden")
            return
    if existing_image is None:
        registry.tag(image_repository + "@" + digest, version)
    if registry.resolve(image_tag) != digest:
        raise ValueError("Image promotion did not retain the scanned digest")
    if not chart_exists:
        publish_chart(registry, chart, chart_repository, chart_tag)
    if not metadata_exists:
        publish_catalog_metadata(registry, metadata_tag, dist / ARTIFACTHUB_REPO_YML)
    if release is None:
        release = github.create(tag, record["revision"], contract.notes(version))
    upload_release_assets(github, release, files, existing_assets, incomplete_assets)


def restore_checkpoint(registry, reference, args):
    candidate = args.candidate_digest or registry.resolve(reference)
    if candidate and not re.fullmatch(r"sha256:[0-9a-f]{64}", candidate):
        raise ValueError("Invalid checkpoint manifest digest")
    record = restore(registry, IMAGE + "@" + candidate, args.root, args.version, args.revision) if candidate else None
    if args.candidate_digest and record is None:
        raise ValueError("The selected immutable release checkpoint is missing")
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        output.write("restored=" + str(record is not None).lower() + "\n")
        if record:
            output.write("digest=" + record["image"].split("@")[1] + "\n")
            output.write("candidate_digest=" + candidate + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("restore", "manifest", "save", "verify-attest", "promote"))
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--version", default=contract.VERSION)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--image")
    parser.add_argument("--candidate-digest", default="")
    parser.add_argument("--oras", type=Path, required=True)
    parser.add_argument("--helm", type=Path, required=True)
    parser.add_argument("--attest", type=Path)
    args = parser.parse_args()
    if args.mode in ("restore", "save", "promote"):
        contract.versioning.require_production(args.version)
    registry = Registry(args.oras, args.helm)
    reference = IMAGE + ":delivery-candidate-" + args.version
    if args.mode == "restore":
        restore_checkpoint(registry, reference, args)
    elif args.mode == "manifest":
        record = checkpoint(args.root, args.version, args.revision, args.image)
        (args.root / CHECKPOINT_JSON).write_text(json.dumps(record, sort_keys=True, indent=2) + "\n")
        verify_checkpoint(args.root, args.version, args.revision)
    elif args.mode == "save":
        save(registry, reference, args.root, args.version, args.revision, args.image)
    elif args.mode == "verify-attest":
        config = {name: os.environ["HANKOSHELL_ATTEST_" + name] for name in ("KEY_ID", "PUBLIC_KEY", "TSA_CERTIFICATE")}
        attest.validate_publisher_trust(config)
        verify_attest(args.root, args.attest, config)
    else:
        promote(registry, GitHub(os.environ["GH_TOKEN"]), args.root)


if __name__ == "__main__":
    main()
