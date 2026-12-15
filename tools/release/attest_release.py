"""Sign and strictly verify the operator delivery before release publication."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import tarfile
import tempfile
from urllib.parse import urlsplit

import yaml

from tools import versions
from tools.release import oci_security
from tools.qualification.checks import release_contract as contract

THIRD_PARTY_NOTICES_COSIGN = "THIRD_PARTY_NOTICES.cosign"
CHECKSUMS_TXT = "checksums.txt"
ATTEST_YAML = "attest.yaml"


ROOT = Path(__file__).resolve().parents[2]


CHECKS = {"schema", "consistency", "signature", "timestamp", "recompute"}
REQUIRED = "signature,timestamp,recompute,success"
PUBLIC_KEY_FILE = "hankoshell-operator-attest-public-key.pem"


def public_key_pem(public_key):
    der = bytes.fromhex("302a300506032b6570032100" + public_key)
    return "-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(der).decode() + "\n-----END PUBLIC KEY-----\n"


def configuration():
    prefix = "HANKOSHELL_ATTEST_"
    config = {name: os.environ.get(prefix + name, "") for name in (
        "KEY_ID", "PUBLIC_KEY", "TSA_URL", "TSA_CERTIFICATE"
    )}
    config["SIGNING_KEY"] = os.environ.pop(prefix + "SIGNING_KEY", "")
    if not all(config.values()):
        raise ValueError("The operator's Attest signer and TSA configuration is required")
    if not re.fullmatch(r"[0-9a-f]{32}", config["KEY_ID"]):
        raise ValueError("Invalid Attest key ID")
    if not re.fullmatch(r"[0-9a-f]{64}", config["PUBLIC_KEY"]):
        raise ValueError("Invalid Attest public key")
    url = urlsplit(config["TSA_URL"])
    if (url.scheme not in ("http", "https") or not url.hostname
            or url.username or url.password or url.query or url.fragment):
        raise ValueError("Expected an explicit RFC 3161 endpoint without credentials")
    if len(config["SIGNING_KEY"]) > 16384 or not config["SIGNING_KEY"].startswith("-----BEGIN " + "PRIVATE KEY-----"):
        raise ValueError("Expected a PKCS#8 signing key")
    if len(config["TSA_CERTIFICATE"]) > 32768:
        raise ValueError("TSA certificate is too large")
    ssl.PEM_cert_to_DER_cert(config["TSA_CERTIFICATE"])
    validate_publisher_trust(config)
    return config


def validate_publisher_trust(config):
    policy = contract.metadata.publisher()["attest"]
    if (config["KEY_ID"] != policy["key_id"] or config["PUBLIC_KEY"] != policy["public_key"]
            or ("TSA_URL" in config and config["TSA_URL"] != policy["tsa_url"])
            or hashlib.sha256(ssl.PEM_cert_to_DER_cert(config["TSA_CERTIFICATE"])).hexdigest() != policy["tsa_certificate_sha256"]):
        raise ValueError("Release trust differs from the reviewed publisher identity")


def trust_output(command, message, **kwargs):
    """Keep key input and tool diagnostics out of logs, including on failure."""
    try:
        result = subprocess.run([str(value) for value in command], capture_output=True,
                                timeout=30, check=False, **kwargs)
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError(message) from None
    if result.returncode:
        raise ValueError(message)
    return result.stdout


def key_id(tool, public_key):
    """Let pinned Attest derive its canonical ID from public material only."""
    if not re.fullmatch(r"[0-9a-f]{64}", public_key):
        raise ValueError("Invalid Attest public key")
    if trust_output([tool, "--version"], "Cannot validate the pinned Attest tool").strip() != ("attest " + versions.get("tools", "attest", "version")).encode():
        raise ValueError("Expected the pinned Attest version")
    with tempfile.TemporaryDirectory(prefix="hankoshell-public-trust-") as directory:
        workspace = Path(directory)
        public = workspace / "signer.pem"
        public.write_text(public_key_pem(public_key))
        trust_output([tool, "keys", "import", "--name", "hankoShell release preflight", public],
                     "Cannot derive the Attest key ID", cwd=workspace)
        output = trust_output([tool, "keys", "list", "--format", "json"],
                              "Cannot read the derived Attest key ID", cwd=workspace)
        try:
            entry = json.loads(output)
        except ValueError:
            raise ValueError("Invalid native Attest key identity") from None
        if (not isinstance(entry, dict) or not isinstance(entry.get("id"), str)
                or not re.fullmatch(r"[0-9a-f]{32}", entry["id"])
                or entry.get("status") != "trusted" or entry.get("private_key_present") is not False):
            raise ValueError("Invalid native Attest key identity")
        return entry["id"]


def validate_public_identity(config, tool):
    if config["KEY_ID"] != key_id(tool, config["PUBLIC_KEY"]):
        raise ValueError("Attest key ID does not match the trusted public key")


def validate_configuration(config, tool, openssl):
    # Parse the actual private key over stdin, never argv or an exported file.
    public_der = trust_output([openssl, "pkey", "-pubout", "-outform", "DER"],
                              "Invalid Attest private key", input=config["SIGNING_KEY"].encode())
    if public_der != bytes.fromhex("302a300506032b6570032100" + config["PUBLIC_KEY"]):
        raise ValueError("Attest private key does not match the trusted Ed25519 public key")
    validate_public_identity(config, tool)
    trust_output([openssl, "x509", "-inform", "PEM", "-outform", "DER"],
                 "Invalid TSA X.509 certificate", input=config["TSA_CERTIFICATE"].encode())


def validate_verdict(report, signer, receipt):
    if not isinstance(report, dict) or set(report) != {"receipt", "verdict", "checks", "signed_by", "warnings",
                                                          "trust_material", "execution", "policy"}:
        raise ValueError("Invalid native Attest verdict")
    if report["execution"] != {"outcome": "success", "failed_steps": 0}:
        raise ValueError("The attested delivery pipeline must have succeeded")
    policy = report["policy"]
    if (not isinstance(policy, dict) or set(policy) != {"required", "unmet"}
            or not isinstance(policy["required"], list)
            or len(policy["required"]) != len(REQUIRED.split(","))
            or set(policy["required"]) != set(REQUIRED.split(",")) or policy["unmet"] != []):
        raise ValueError("Attest must enforce signature, timestamp, recompute and success")
    trust = report["trust_material"]
    if trust != {"state": "none", "issuer": None, "sequence": None,
                 "valid_until": None, "judged_by": "local clock"}:
        raise ValueError("Expected the configured local publisher trust store")
    checks = report["checks"]
    if (report["receipt"] != str(receipt) or report["verdict"] != "pass"
            or report["signed_by"] != signer or report["warnings"] != []
            or not isinstance(checks, list) or len(checks) != len(CHECKS)):
        raise ValueError("Attest requires the expected receipt and signer without warnings")
    if any(not isinstance(check, dict) or set(check) != {"name", "status", "detail"}
           or not isinstance(check["name"], str) or check["status"] != "pass" or not isinstance(check["detail"], str)
           for check in checks) or {check["name"] for check in checks} != CHECKS:
        raise ValueError("All five native Attest checks must pass")


def check_checksums(files, covered):
    recorded = {}
    for line in files[CHECKSUMS_TXT].read_text().splitlines():
        match = re.fullmatch(r"([0-9a-f]{64}) {2}([a-zA-Z0-9_.-]+)", line)
        if not match or match[2] in recorded or match[2] not in covered:
            raise ValueError("Invalid or duplicate artifact checksum")
        recorded[match[2]] = match[1]
    if set(recorded) != covered or any(hashlib.sha256(files[name].read_bytes()).hexdigest() != digest for name, digest in recorded.items()):
        raise ValueError("Delivery artifact checksum mismatch")


def check_reviewed_copies(files):
    if files["oci-vulnerability-policy.json"].read_bytes() != oci_security.POLICY.read_bytes():
        raise ValueError("Delivered OCI vulnerability policy mismatch")
    for name, source in (("dependency-policy.json", "security/dependency-policy.json"),
                         ("THIRD_PARTY_NOTICES", "THIRD_PARTY_NOTICES"),
                         (THIRD_PARTY_NOTICES_COSIGN, THIRD_PARTY_NOTICES_COSIGN)):
        if files[name].read_bytes() != (contract.ROOT / source).read_bytes():
            raise ValueError("Delivered dependency policy/notices mismatch: " + name)


def check_chart(chart_path, image, version):
    with tarfile.open(chart_path) as chart:
        entries = [chart.getmember("hankoshell-operator/" + name) for name in ("values.yaml", "Chart.yaml")]
        if any(not entry.isfile() or entry.size > 1024**2 for entry in entries):
            raise ValueError("Invalid packaged chart metadata")
        values, metadata = (yaml.safe_load(chart.extractfile(entry)) for entry in entries)
    if (values["image"]["repository"] + "@" + values["image"]["digest"] != image or values["image"].get("tag")
            or metadata["appVersion"] != version):
        raise ValueError("Packaged chart must select the scanned image digest and release version")


def check_olm_bundle(bundle_path, image, version):
    with tarfile.open(bundle_path) as bundle:
        entries = bundle.getmembers()
        names = {entry.name for entry in entries}
        # The generator names CRDs after their Kubernetes identity, not the
        # chart filename. Compare the actual API inventory instead.
        expected_owned = {yaml.safe_load(path.read_text())["metadata"]["name"] for path in (contract.ROOT / "charts/hankoshell-operator/crds").glob("*.yaml")}
        expected_names = {"manifests/" + name + ".yaml" for name in expected_owned} | {
            "manifests/hankoshell-operator.clusterserviceversion.yaml", "metadata/annotations.yaml",
            "tests/scorecard/config.yaml", "bundle.Dockerfile"}
        if names != expected_names or len(names) != len(entries) or any(not entry.isfile() or entry.size > 2 * 1024**2 for entry in entries):
            raise ValueError("Packaged OLM bundle has an unexpected inventory")
        crds = [yaml.safe_load(bundle.extractfile(entry)) for entry in entries if entry.name.startswith("manifests/")]
    owned = {doc["metadata"]["name"] for doc in crds if doc.get("kind") == "CustomResourceDefinition"}
    csvs = [doc for doc in crds if doc.get("kind") == "ClusterServiceVersion"]
    if owned != expected_owned or len(csvs) != 1:
        raise ValueError("Packaged OLM bundle has an unexpected inventory")
    csv = csvs[0]
    operator = csv["spec"]["install"]["spec"]["deployments"][0]["spec"]["template"]["spec"]["containers"][0]
    if csv["spec"]["version"] != version or operator["image"] != image:
        raise ValueError("Packaged OLM bundle must select the scanned image and release version")


def delivery_files(dist, version, revision, image, *, fresh_scan=True):
    chart_path = contract.metadata.chart_file(dist, version)
    expected = {chart_path.name, "image-digest.txt",
                "source-revision.txt", CHECKSUMS_TXT, "checksums.sigstore.json",
                "artifacthub-repo.yml", PUBLIC_KEY_FILE, "oci-security.json",
                "trivy-amd64.json", "trivy-arm64.json", "oci-vulnerability-policy.json", "release-notes.md",
                "THIRD_PARTY_NOTICES", THIRD_PARTY_NOTICES_COSIGN, "dependency-policy.json",
                f"hankoshell-operator-olm-{version}.tar.gz"}
    files = {path.name: path for path in dist.iterdir()}
    if set(files) != expected or any(path.is_symlink() or not path.is_file() for path in files.values()):
        raise ValueError("Expected only the exact operator release artifacts")
    if files["image-digest.txt"].read_text().strip() != image or files["source-revision.txt"].read_text().strip() != revision:
        raise ValueError("Delivery image/source identity mismatch")
    if files["release-notes.md"].read_text() != contract.notes(version):
        raise ValueError("Delivery must include the reviewed curated release notes")
    check_checksums(files, expected - {CHECKSUMS_TXT, "checksums.sigstore.json"})
    check_reviewed_copies(files)
    oci_security.verify(dist, revision, version, image.split("@")[1], fresh=fresh_scan)
    check_chart(chart_path, image, version)
    check_olm_bundle(files[f"hankoshell-operator-olm-{version}.tar.gz"], image, version)
    return files


def sign_delivery(args, config):
    files = delivery_files(args.dist, args.version, args.revision, args.image)
    sign_files(args, config, files)


def sign_files(args, config, files, *, extra=None, bundle_name="hankoshell-operator-attest.tar.gz"):
    if subprocess.check_output([str(args.attest), "--version"], text=True).strip() != "attest " + versions.get("tools", "attest", "version"):
        raise ValueError("Expected the pinned Attest version")
    if files[PUBLIC_KEY_FILE].read_text() != public_key_pem(config["PUBLIC_KEY"]):
        raise ValueError("Published Attest key must match the independently trusted delivery signer")
    validate_configuration(config, args.attest, args.openssl)
    workspace = args.workspace.resolve()
    workspace.mkdir(mode=0o700, parents=True, exist_ok=False)
    shutil.copyfile(ROOT / ATTEST_YAML, workspace / ATTEST_YAML)
    delivery = workspace / "delivery"
    delivery.mkdir()
    hashes = {}
    for name, path in files.items():
        target = delivery / name
        shutil.copyfile(path, target)
        hashes[name] = hashlib.sha256(target.read_bytes()).hexdigest()
    manifest = {
        "scope": "verified-release-delivery; build not supervised by Attest",
        "repository": "Alien6-Studio/hankoshell-operator",
        "source_revision": args.revision,
        "version": args.version,
        "image": args.image,
        "workflow_run": args.run_url,
        "artifacts": hashes,
    }
    if set(extra or {}) & set(manifest):
        raise ValueError("Additional delivery metadata cannot override its identity")
    manifest.update(extra or {})
    (delivery / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    trust = workspace / ".attest/trust"
    (trust / "tsa").mkdir(parents=True)
    (trust / f'{config["KEY_ID"]}.pub').write_text(public_key_pem(config["PUBLIC_KEY"]))
    (trust / "trust.toml").write_text(
        'version = 1\n\n[[key]]\n' + f'id = "{config["KEY_ID"]}"\nname = "hankoShell Operator release"\nstatus = "trusted"\n')
    (trust / "tsa/issuer.crt").write_text(config["TSA_CERTIFICATE"])
    keys = workspace / ".attest/keys"
    keys.mkdir(mode=0o700)
    key = keys / f'{config["KEY_ID"]}.key'
    try:
        descriptor = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w") as stream:
            stream.write(config.pop("SIGNING_KEY"))
        subprocess.run([str(args.attest), "run", "--pipeline", ATTEST_YAML, "--sign",
                        "--timestamp", "--key", config["KEY_ID"], "--tsa", config["TSA_URL"]],
                       cwd=workspace, check=True, timeout=180)
    finally:
        key.unlink(missing_ok=True)
    receipts = list((workspace / ".attest/receipts").glob("*.yaml"))
    if len(receipts) != 1:
        raise ValueError("Expected one fresh delivery receipt")
    receipt = workspace / "receipt.yaml"
    shutil.copyfile(receipts[0], receipt)
    result = subprocess.run([str(args.attest), "verify", str(receipt), "--recompute",
                             "--workspace", str(workspace), "--trust-store", str(trust),
                             "--offline", "--require", REQUIRED, "--format", "json"],
                            capture_output=True, text=True, check=True, timeout=120)
    report = json.loads(result.stdout)
    validate_verdict(report, config["PUBLIC_KEY"], receipt)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "attest-verification.json").write_text(json.dumps(report, indent=2) + "\n")
    with tarfile.open(args.output / bundle_name, "w:gz") as archive:
        for name in (ATTEST_YAML, "receipt.yaml", "delivery"):
            archive.add(workspace / name, arcname=name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-config", action="store_true")
    parser.add_argument("--attest", type=Path)
    parser.add_argument("--openssl", type=Path, default=Path("/usr/bin/openssl"))
    parser.add_argument("--dist", type=Path)
    parser.add_argument("--workspace", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--revision")
    parser.add_argument("--version")
    parser.add_argument("--image")
    parser.add_argument("--run-url")
    args = parser.parse_args()
    config = configuration()
    if args.check_config:
        if args.attest is None:
            parser.error("Configuration verification requires the pinned --attest tool")
        validate_configuration(config, args.attest.resolve(), args.openssl)
        return
    if any(value is None for name, value in vars(args).items() if name != "check_config"):
        parser.error("All delivery arguments are required")
    if not re.fullmatch(r"[0-9a-f]{40}", args.revision):
        parser.error("Expected the full source revision")
    if not re.fullmatch(r"(?a)\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", args.version):
        parser.error("Expected a release version")
    if not re.fullmatch(r"ghcr\.io/alien6-studio/hankoshell-operator@sha256:[0-9a-f]{64}", args.image):
        parser.error("Expected the exact operator image digest")
    if not re.fullmatch(r"(?a)https://github\.com/Alien6-Studio/hankoshell-operator/actions/runs/[1-9]\d*", args.run_url):
        parser.error("Expected the operator workflow run URL")
    args.attest = args.attest.resolve()
    sign_delivery(args, config)


if __name__ == "__main__":
    main()
