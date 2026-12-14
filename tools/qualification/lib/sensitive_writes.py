"""Exact targets approved by the disposable fixture administrator, never runtime.

This helper does not apply grants or grant authority to a CR author. The installed
fixture's independent administrator reviews its own requested corpus before
submitting it; the operator identity cannot change its Role or admission policy.
"""
import hashlib
import re

NAME = re.compile(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?([.][a-z0-9]([-a-z0-9]*[a-z0-9])?)*")


def exact_name(value):
    return isinstance(value, str) and len(value) <= 253 and NAME.fullmatch(value) is not None


def credential_name(prefix, client_id):
    value = prefix + client_id
    return value if exact_name(value) else prefix[:-1] + "." + hashlib.sha256(client_id.encode()).hexdigest()


def credential_targets(kind, spec, namespace):
    client_id = spec.get("clientID")
    if not isinstance(client_id, str) or not client_id:
        return
    if kind == "HankoApplication" and spec.get("type") != "spa":
        yield "secrets", credential_name("hanko-app-", client_id), namespace
    if kind == "HankoServiceAccount" and (spec.get("authentication") or {}).get("mode", "Secret") == "Secret":
        yield "secrets", credential_name("hanko-sa-", client_id), namespace


def kind_targets(kind, metadata, spec, namespace):
    if kind == "HankoApplication":
        for target in (spec.get("clientSecretProjections") or []):
            yield "secrets", target.get("name"), target.get("namespace")
        for target in (spec.get("runtimeBindings") or []):
            yield "secrets", (target.get("credentials") or {}).get("secretRef"), (target.get("workload") or {}).get("namespace")
    if kind == "HankoKeycloakInstance":
        if spec.get("mode") == "managed":
            yield "deployments", metadata.get("name"), namespace
        if spec.get("rotateAdminCredentials") is True:
            yield "secrets", (spec.get("adminRef") or {}).get("name"), namespace
    if kind == "HankoTenant":
        yield "secrets", (spec.get("hubTokenSecretRef") or {}).get("name"), namespace
    if kind == "HankoOperation" and spec.get("type") == "Clone":
        clone = spec.get("clone") or {}
        yield "deployments", clone.get("targetName"), clone.get("targetNamespace", namespace)


def managed(obj, namespace):
    if obj.get("apiVersion", "").split("/")[0] != "hanko.sh":
        return False
    metadata, spec = obj.get("metadata") or {}, obj.get("spec") or {}
    if metadata.get("namespace", "default") != namespace:
        return False
    return spec.get("mode") != "Observe" and "hanko.sh/imported-by" not in (metadata.get("labels") or {})


def declared_targets(objects, namespace="auth"):
    result = {"secrets": set(), "deployments": set()}
    for obj in objects:
        if not managed(obj, namespace):
            continue
        metadata, spec, kind = obj.get("metadata") or {}, obj.get("spec") or {}, obj.get("kind")
        for target, name, target_namespace in [*credential_targets(kind, spec, namespace), *kind_targets(kind, metadata, spec, namespace)]:
            if target_namespace == namespace and exact_name(name):
                result[target].add(name)
    return result
