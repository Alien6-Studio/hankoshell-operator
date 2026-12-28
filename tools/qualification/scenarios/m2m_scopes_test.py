"""Upgrade the pinned public operator, then qualify native M2M API access."""
import argparse
import base64
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time
from urllib.request import urlopen

import yaml

from tools.qualification.lib.sensitive_write_probe import probe as sensitive_write_probe
from tools.qualification.scenarios import system_test as system
from tools.qualification.scenarios import service_account_scopes_installed as scopes

ROOT = Path(__file__).resolve().parents[3]


class PredecessorSystem(system.System):
    """Installs the published predecessor from its own chart."""

    def install(self):
        service = self.get("service", "kubernetes", "default")["spec"]["clusterIP"]
        endpoints = self.get("endpoints", "kubernetes", "default")["subsets"][0]["addresses"]
        values = {"fullnameOverride": "system-operator", "image": {"repository": self.registry + "/hankoshell-operator", "digest": self.args.digest},
                  "resources": {"limits": {"cpu": "1", "memory": "256Mi"}},
                  "keycloak": {"url": "https://keycloak.auth.svc:8443", "credentialsSecret": "operator-credentials", "caSecret": "operator-ca"},
                  "networkPolicy": {"kubernetesAPIServiceCIDRs": [service + "/32"],
                                    "kubernetesAPIEndpointCIDRs": [item["ip"] + "/32" for item in endpoints]}}
        if getattr(self, "workload_grants", None):
            values["workloadBinding"] = {"grants": self.workload_grants}
        values.update(getattr(self, "install_values", {}))
        values["sensitiveWrites"] = {kind: sorted(set(values.get("sensitiveWrites", {}).get(kind, [])) | names)
                                    for kind, names in self.sensitive_write_names.items()} | {"projections": values.get("sensitiveWrites", {}).get("projections", [])}
        file = self.private / "values.yaml"
        file.write_text(yaml.safe_dump(values))
        system.run([self.args.helm, "install", "system", self.chart_path, "--namespace", "auth",
             "--kubeconfig", self.config, "--values", file, "--wait", "--timeout", "180s"])
        self.sensitive_write_values = file
        pod = json.loads(self.kubectl("get", "pods", "-n", "auth", "-l", "app.kubernetes.io/instance=system", "-o", "json"))["items"][0]
        container = pod["spec"]["containers"][0]
        if container["image"] != self.registry + "/hankoshell-operator@" + self.args.digest:
            raise ValueError("Installed image is not the scanned graph")
        self.sensitive_write_checks = sensitive_write_probe(self)
        if hasattr(self, "record"):
            for label, passed in self.sensitive_write_checks.items():
                self.record("sensitive_writes_" + label, passed)
        if (pod["spec"]["securityContext"]["runAsNonRoot"] is not True or container["securityContext"]["readOnlyRootFilesystem"] is not True
                or (("--metrics-bind-address=0" in container["args"]) != (not values.get("metrics", {}).get("enabled", False)))):
            raise ValueError("Installed chart hardening/metrics contract differs")
        for namespace, expected in (("auth", "yes"), ("other", "no")):
            result = self.kubectl("auth", "can-i", "get", "secrets", "-n", namespace, "--as", "system:serviceaccount:auth:system-operator") if expected == "yes" else subprocess.run(
                [str(self.args.kubectl), "--kubeconfig", str(self.config), "auth", "can-i", "get", "secrets", "-n", namespace,
                 "--as", "system:serviceaccount:auth:system-operator"], capture_output=True, timeout=30).stdout.decode().strip()
            if result != expected:
                raise ValueError("Operator Kubernetes namespace boundary differs")

    def refresh_sensitive_grants(self, values):
        """Replay the predecessor's own chart grants, never candidate RBAC."""
        self.sensitive_write_values.write_text(yaml.safe_dump(values))
        manifest = system.run([self.args.helm, "template", "system", self.chart_path, "--namespace", "auth",
            "--kube-version", self.args.kubernetes_version, "--values", self.sensitive_write_values])
        grants = [doc for doc in yaml.safe_load_all(manifest) if doc and
            (doc["kind"] in ("Role", "RoleBinding") and doc["metadata"]["name"] in ("system-operator", "system-operator-sensitive-projections") or
             doc["kind"] == "ValidatingAdmissionPolicy" and "-sensitive-" in doc["metadata"]["name"])]
        if not any(doc["kind"] == "Role" and doc["metadata"]["name"] == "system-operator" for doc in grants) or sum(doc["kind"] == "ValidatingAdmissionPolicy" for doc in grants) != 2:
            raise ValueError("Authentic predecessor chart cannot provide the declared sensitive-write boundary")
        self.kubectl("apply", "-f", "-", input=yaml.safe_dump_all(grants).encode())


def transition(fixture, chart, digest, deployments):
    for namespace, name, release, _ in deployments:
        fixture.kubectl("scale", "deployment/" + name, "-n", namespace, "--replicas=0")
        system.wait("previous manager stopped", lambda namespace=namespace, release=release: not json.loads(
            fixture.kubectl("get", "pods", "-n", namespace, "-l", "app.kubernetes.io/instance=" + release, "-o", "json"))["items"], seconds=120)
    crds = system.run([fixture.args.helm, "show", "crds", chart])
    if not list(yaml.safe_load_all(crds)):
        raise ValueError("Historical or candidate chart has no CRDs")
    fixture.kubectl("apply", "-f", "-", input=crds.encode())
    for namespace, name, release, values in deployments:
        values = copy.deepcopy(values)
        values["image"] = {"repository": fixture.registry + "/hankoshell-operator", "digest": digest, "tag": ""}
        values["replicaCount"] = 1
        config = fixture.private / (namespace + "-transition.yaml")
        config.write_text(yaml.safe_dump(values))
        system.run([fixture.args.helm, "upgrade", release, chart, "--namespace", namespace,
                    "--kubeconfig", fixture.config, "--values", config, "--wait", "--timeout", "180s"])
        fixture.kubectl("rollout", "status", "deployment/" + name, "-n", namespace, "--timeout=180s")
        pods = json.loads(fixture.kubectl("get", "pods", "-n", namespace, "-l", "app.kubernetes.io/instance=" + release, "-o", "json"))["items"]
        if not pods or any(container["image"] != fixture.registry + "/hankoshell-operator@" + digest for pod in pods for container in pod["spec"]["containers"]):
            raise ValueError("Transition did not install the selected immutable image")


def retained(fixture, name):
    client = fixture.client("managed", name)
    secret = fixture.get("secret", "hanko-sa-" + name)
    base = "/admin/realms/managed/clients/" + client["id"]
    return {"client": client["id"], "secret_uid": secret["metadata"]["uid"], "credential": secret["data"]["client_secret"],
            "defaults": sorted(fixture.api("GET", base + "/default-client-scopes"), key=lambda s: s["id"]),
            "optional": sorted(fixture.api("GET", base + "/optional-client-scopes"), key=lambda s: s["id"])}


def predecessor_chart(fixture, predecessor):
    chart = fixture.private / ("hankoshell-operator-" + predecessor["version"] + ".tgz")
    with urlopen(predecessor["chart"], timeout=60) as response:
        data = response.read(4 * 1024 * 1024 + 1)
    if hashlib.sha256(data).hexdigest() != predecessor["chart_sha256"]:
        raise ValueError("Public predecessor chart differs from the reviewed release")
    chart.write_bytes(data)
    return chart


def upgraded_retained(fixture, name, before, reconciled):
    system.wait("fresh upgraded service account reconciliation", lambda: fixture.ready("hankoserviceaccount", name) and
                fixture.get("hankoserviceaccount", name).get("status", {}).get("lastReconciled") not in (None, reconciled))
    current = retained(fixture, name)
    if any(current[field] != before[field] for field in ("client", "secret_uid", "credential")):
        raise ValueError("M2M upgrade replaced native identity or rotated a credential")
    if name == "scope-unmanaged" and current != before:
        raise ValueError("M2M upgrade changed omitted-scope attachments")


def qualify(args, predecessor):
    candidate = args.digest
    old_digest = predecessor["image"].split("@", 1)[1]
    with tempfile.TemporaryDirectory(prefix="hanko-m2m-scopes-private-") as directory:
        fixture = PredecessorSystem(args, Path(directory))
        try:
            fixture.create_cluster()
            system.run([args.oras, "cp", predecessor["image"], "--to-plain-http", fixture.registry + "/hankoshell-operator:predecessor"])
            if system.publication.publish.Registry(args.oras, args.helm, plain_http=True).resolve(fixture.registry + "/hankoshell-operator:predecessor") != old_digest:
                raise ValueError("Public predecessor image digest changed")
            fixture.keycloak()
            fixture.chart_path, args.digest = predecessor_chart(fixture, predecessor), old_digest
            fixture.install()
            fixture.apply_approved({"apiVersion": "hanko.sh/v1alpha1", "kind": "HankoRealm", "metadata": {"name": "managed", "namespace": "auth"},
                                    "spec": {"displayName": "M2M upgrade qualification"}})
            system.wait("public predecessor realm", lambda: fixture.ready("hankorealm", "managed"))
            fixture.token = fixture.access_token({"client_id": "admin-cli", "grant_type": "password", "username": "fixture-admin", "password": fixture.password})
            fixture.token_at = time.monotonic()
            for name in (scopes.READ, scopes.WRITE):
                fixture.api("POST", "/admin/realms/managed/client-scopes", {"name": name, "protocol": "openid-connect", "attributes": {"include.in.token.scope": "true"}})
            for name in ("scope-reader", "scope-unmanaged"):
                spec = {"realmRef": "managed", "clientID": name, "tokenClaims": [{"name": "artifact-audience", "claim": "aud", "value": scopes.AUDIENCE,
                        "addToAccessToken": True, "addToIDToken": False, "addToUserInfo": False, "addToIntrospection": True}]}
                if name == "scope-reader":
                    spec["scopes"] = ["basic", "service_account", scopes.READ]
                fixture.apply_approved({"apiVersion": "hanko.sh/v1alpha1", "kind": "HankoServiceAccount", "metadata": {"name": name, "namespace": "auth"}, "spec": spec})
                system.wait("public predecessor service account", lambda name=name: fixture.ready("hankoserviceaccount", name))
            before = {name: retained(fixture, name) for name in ("scope-reader", "scope-unmanaged")}
            reconciled = {name: fixture.get("hankoserviceaccount", name).get("status", {}).get("lastReconciled") for name in before}
            if scopes.READ in {s["name"] for s in before["scope-reader"]["defaults"]}:
                raise ValueError("Predecessor did not reproduce the missing scope behavior")
            # Every grant approved so far: the chart refuses to revoke a credential Secret still in use.
            values = yaml.safe_load(fixture.sensitive_write_values.read_text())
            args.digest, fixture.chart_path = candidate, ROOT / "charts/hankoshell-operator"
            transition(fixture, fixture.chart_path, candidate, [("auth", "system-operator", "system", values)])
            for name in before:
                upgraded_retained(fixture, name, before[name], reconciled[name])
            if scopes.READ not in {s["name"] for s in retained(fixture, "scope-reader")["defaults"]}:
                raise ValueError("Upgrade did not apply the existing scope declaration")
            print("Installed OAuth scopes: public 1.2.0 upgrade applies existing declarations and preserves omitted scopes, UUIDs and credentials passed", flush=True)
            report = scopes.qualify(fixture, system.run, system.wait)
            private_values = [secret for values in before.values()
                              for secret in (values["credential"], base64.b64decode(values["credential"]).decode())]
            public = fixture.kubectl("logs", "deployment/system-operator", "-n", "auth") + fixture.kubectl("get", "events", "-n", "auth", "-o", "json")
            if system.contains_jwt(public) or any(value in public for value in fixture.sensitive + private_values):
                raise ValueError("M2M credential detected in fixture logs or events; withheld")
            report.update({"version": system.VERSION, "revision": args.revision, "image_digest": candidate, "predecessor": predecessor,
                           "keycloak": system.KEYCLOAK_VERSION, "kubernetes": system.KUBERNETES_VERSION,
                           "upgrade_preserves_identity_credentials_and_unmanaged_scopes": True, "no_credentials_in_logs_events": True})
            return report
        finally:
            args.digest = candidate
            fixture.cleanup()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("archive", "evidence", "output", "kind", "kubectl", "helm", "oras", "openssl"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("digest", "revision"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--all-keycloak-versions", action="store_true")
    args = parser.parse_args()
    args.kubernetes_version = system.KUBERNETES_VERSION
    system.publication.publish.contract.security.verify(args.evidence, args.revision, system.VERSION, args.digest, args.archive)
    predecessor = json.loads((ROOT / "tools/qualification/config/m2m-public-predecessor.json").read_text())
    reports = []
    for version in system.PINS["keycloak"]["versions"] if args.all_keycloak_versions else [system.KEYCLOAK_VERSION]:
        system.KEYCLOAK_VERSION, system.KEYCLOAK = version, system.PINS["keycloak"]["images"][version]
        reports.append(qualify(args, predecessor))
    args.output.write_text(json.dumps({"result": "pass", "cells": reports}, indent=2) + "\n")


if __name__ == "__main__":
    main()
