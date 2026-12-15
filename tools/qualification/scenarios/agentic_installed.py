"""A2A 1.0 to bounded native exchange to MCP and an independent backend token."""
import copy
import hashlib
import json
from pathlib import Path
import statistics
import secrets
import subprocess
import time

import yaml

OAUTH_BOUNDED_DELEGATION_V1 = "oauth.bounded-delegation.v1"
MESSAGE_SEND = "/message:send"
INVOICE_READ = "invoice#read"


ROOT = Path(__file__).resolve().parents[3]
BASE = "https://delegation-resource.auth.svc:8445"


class AgentProbeFailure(ValueError):
    def __init__(self, kind):
        self.kind = kind
        super().__init__("Private agent protocol probe failed: " + kind)


MCP_HEADERS = {"MCP-Protocol-Version": "2025-11-25"}
RPC = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_invoice", "arguments": {}}}
PROBE_FAILURES = ("tls", "timeout", "connection", "http_protocol", "response_json", "input", "unknown")
TELEMETRY_FIELDS = {"schema", "time", "trace_id", "span_id", "parent_span_id", "stage", "decision", "policy_revision",
                    "actor_ref", "subject_ref", "audience_ref", "coverage"}


def refused(result):
    return result["http_status"] == 403 and not result["completed"]


def backend_allowed(events):
    return any(value["stage"] == "downstream" and value["decision"] == "allow" for value in events)


def mount_secret(spec, name, secret_name):
    spec["volumes"].append({"name": name, "secret": {"secretName": secret_name, "defaultMode": 288}})
    spec["containers"][0]["volumeMounts"].append({"name": name, "mountPath": "/" + name, "readOnly": True})


class AgenticRun:
    """Installed A2A → native exchange → MCP → backend qualification state."""

    def __init__(self, fixture, wait):
        self.fixture, self.wait = fixture, wait
        self.untrusted_trace = "f" * 32
        self.headers = {"A2A-Version": "1.0", "traceparent": "00-" + self.untrusted_trace + "-" + "e" * 16 + "-01"}
        self.body = {"message": {"messageId": "synthetic-message", "role": "ROLE_USER", "parts": [{"text": "Read the synthetic invoice"}]}}
        self.settings = self.config = self.spec = self.mcp = self.backend = self.sender = None

    def apply_identities(self):
        fixture, wait = self.fixture, self.wait
        manifests = list(yaml.safe_load_all((ROOT / "examples/agent-authority/identities.yaml").read_text()))
        for value in manifests:
            value["metadata"]["namespace"] = "auth"
            if value["kind"] != "HankoResourceServer":
                fixture.apply_approved(value)
                resource = value["kind"].lower()
                wait("agent software identity", lambda value=value, resource=resource: fixture.ready(resource, value["metadata"]["name"]), 180)
        for value in manifests:
            if value["kind"] == "HankoResourceServer":
                fixture.apply(value)
                wait("distinct protected agent audience", lambda value=value: fixture.iam_reconciled("hankoresourceserver", value["metadata"]["name"]), 180)
        return manifests

    def native_resource(self, client, name):
        values = self.fixture.api("GET", f'/admin/realms/managed/clients/{client["id"]}/authz/resource-server/resource')
        matches = [value for value in values if value.get("name") == name]
        if len(matches) != 1:
            raise ValueError("Agent fixture native resource read-back ambiguous")
        return matches[0].get("_id") or matches[0]["id"]

    def prepare_fixture(self):
        fixture = self.fixture
        ingress, self.mcp, self.backend = (fixture.client("managed", name) for name in ("agent-b-ingress", "agent-mcp-api", "agent-business-api"))
        mcp = self.mcp
        actor, subject = (fixture.client("managed", name) for name in ("agent-b", "agent-a"))
        actor_user, subject_user = (fixture.api("GET", f'/admin/realms/managed/clients/{client["id"]}/service-account-user')["id"]
                                   for client in (actor, subject))
        document = json.loads(mcp.get("attributes", {})[OAUTH_BOUNDED_DELEGATION_V1])
        if document.get("phase") != "Committed":
            raise ValueError("Agent grant is not committed")
        self.settings = {"issuer": fixture.provider_url + "/realms/managed", "audience": "agent-mcp-api",
                    "resources": {"/allowed": self.native_resource(mcp, "invoice"), "/denied": self.native_resource(mcp, "foreign-invoice")},
                    "agentic": {"a2aAudience": "agent-b-ingress", "a2aResource": self.native_resource(ingress, "tasks"),
                        "downstreamAudience": "agent-business-api", "downstreamResource": self.native_resource(self.backend, "invoice"),
                        "actorClient": "agent-b", "actorSubject": actor_user, "subjectClient": "agent-a", "subjectSubject": subject_user,
                        "actorCredentials": "/fixture/actor.json", "subjectCredentials": "/fixture/subject.json",
                        "publicURL": BASE, "resourceName": "invoice", "policyRevision": hashlib.sha256(mcp["attributes"][OAUTH_BOUNDED_DELEGATION_V1].encode()).hexdigest()}}
        self.config = fixture.get("configmap", "delegation-resource")
        self.config["data"].update({"settings.json": json.dumps(self.settings),
            "actor.json": json.dumps({"client_id": "agent-b", "client_secret_path": "/actor/client_secret"}),
            "subject.json": json.dumps({"client_id": "agent-a", "client_secret_path": "/subject/client_secret"})})
        pod = fixture.get("pod", "delegation-resource")
        self.spec = copy.deepcopy(pod["spec"])
        for name, client in (("actor", "agent-b"), ("subject", "agent-a")):
            # Capture only in private driver memory for the existing leak detector.
            fixture.secret_value(client)
            mount_secret(self.spec, name, "hanko-sa-" + client)

    def refresh_policy_revision(self):
        raw_document = self.fixture.client("managed", "agent-mcp-api")["attributes"][OAUTH_BOUNDED_DELEGATION_V1]
        self.settings["agentic"]["policyRevision"] = hashlib.sha256(raw_document.encode()).hexdigest()
        return raw_document

    def restart_fixture(self, probe_case=""):
        fixture, config = self.fixture, self.config
        self.settings["agentic"]["qualificationProbe"] = probe_case
        config["data"]["settings.json"] = json.dumps(self.settings)
        fixture.apply({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "delegation-resource", "namespace": "auth"}, "data": config["data"]})
        fixture.kubectl("delete", "pod", "delegation-resource", "-n", "auth", "--wait=true")
        fixture.apply({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "delegation-resource", "namespace": "auth", "labels": {"app": "delegation-resource"}}, "spec": self.spec})
        fixture.kubectl("wait", "--for=condition=Ready", "pod/delegation-resource", "-n", "auth", "--timeout=180s")
        # Pod Ready does not wait for Service routing to converge. Only retry
        # this unauthenticated, side-effect-free TLS discovery request; the
        # task/exchange requests below retain their single-attempt semantics.
        self.wait("agent HTTPS service routing", self.reachable, 60)

    def reachable(self):
        try:
            return self.probe("ready", endpoint=BASE).get("ready") is True
        except AgentProbeFailure as error:
            if error.kind in ("connection", "timeout"):
                return False
            raise

    def probe(self, action, **private):
        fixture = self.fixture
        anchor = fixture.workload_anchors["delegation-actor"]
        request = {"action": action, "issuer": fixture.provider_url + "/realms/managed", **private}
        script = (ROOT / "tools/qualification/fixtures/agentic_pod_probe.py").read_text()
        wrapper = "import sys,io\nsys.stdin=io.StringIO(" + repr(json.dumps(request)) + ")\n" + script
        command = [str(fixture.args.kubectl), "--kubeconfig", str(fixture.config), "exec", "-i", "-n", "workload", anchor["pod"], "--", "python", "-"]
        result = subprocess.run(command, input=wrapper.encode(), capture_output=True, timeout=60, check=False)
        if len(result.stdout) > 65536:
            raise AgentProbeFailure("output_limit")
        try:
            value = json.loads(result.stdout)
        except ValueError:
            raise AgentProbeFailure("exec") from None
        if result.returncode or value.get("probe_failed"):
            kind = value.get("failure_kind")
            raise AgentProbeFailure(kind if kind in PROBE_FAILURES else "exec")
        if value.get("access_token"):
            fixture.sensitive.append(value["access_token"])
        return value

    def input_token(self, client, audience, permission):
        value = self.probe("input", client=client, audience=audience, permissions=[permission], private_secret=self.fixture.secret_value(client))
        if value.get("http_status") != 200 or not value.get("access_token"):
            raise ValueError("Native agent input unavailable")
        return value["access_token"]

    def invoke(self):
        self.body["message"]["messageId"] = secrets.token_hex(16)
        return self.probe("request", endpoint=BASE + MESSAGE_SEND, bearer=self.input_token("agent-a", "agent-b-ingress", "tasks#invoke"),
                          headers=self.headers, body=self.body)

    def traces(self):
        logs = self.fixture.kubectl("logs", "delegation-resource", "-n", "auth", "--tail=500")
        records = []
        for line in logs.splitlines():
            try:
                value = json.loads(line)
            except ValueError:
                continue
            if value.get("schema") == 1 and value.get("stage"):
                if set(value) - TELEMETRY_FIELDS:
                    raise ValueError("Agent telemetry exceeded its privacy allowlist")
                records.append(value)
        self.fixture.record("untrusted_trace_parent_is_not_authority", all(value["trace_id"] != self.untrusted_trace for value in records))
        return records

    def sample_flows(self):
        fixture = self.fixture
        measurements, exchange_measurements = [], []
        for _ in range(3):
            self.body["message"]["messageId"] = secrets.token_hex(16)
            result = self.probe("request", endpoint=BASE + MESSAGE_SEND, bearer=self.sender, headers=self.headers, body=self.body)
            fixture.record("a2a_native_exchange_mcp_backend_allowed", result["http_status"] == 200 and result["completed"] is True)
            measurements.append(result["elapsed_ms"])
            exchange = self.probe("exchange", client="agent-b", audience="agent-mcp-api",
                                  actor=self.input_token("agent-b", "agent-mcp-api", INVOICE_READ),
                                  subject=self.input_token("agent-a", "agent-mcp-api", INVOICE_READ),
                                  private_secret=fixture.secret_value("agent-b"))
            fixture.record("fresh_native_exchange_latency_sample_issued", exchange["http_status"] == 200 and exchange["issued"])
            exchange_measurements.append(exchange["elapsed_ms"])
        observed = self.traces()
        completed_traces = {value["trace_id"] for value in observed if value["stage"] == "task" and value["decision"] == "allow"}
        fixture.record("each_success_has_a_complete_trace", len(completed_traces) == 3)
        for trace in completed_traces:
            chain = [value for value in observed if value["trace_id"] == trace]
            fixture.record("a2a_exchange_mcp_backend_otlp_correlate", {value["stage"] for value in chain} == {"a2a", "exchange", "mcp", "downstream", "task"}
                           and all(value["coverage"] == "exported" for value in chain))
        return measurements, exchange_measurements

    def protocol_refusals(self):
        body, headers = self.body, self.headers
        for name, changed in (("caller_task_id", {**body, "message": {**body["message"], "taskId": "untrusted-task"}}),
                               ("agent_card_not_authority", {**body, "agentCard": {"scope": "write"}})):
            result = self.probe("request", endpoint=BASE + MESSAGE_SEND, bearer=self.sender, headers=headers, body=changed)
            self.fixture.record(name, result["http_status"] == 400 and result["completed"] is False)
        mcp_input = self.input_token("agent-b", "agent-mcp-api", INVOICE_READ)
        for name, bearer, endpoint, payload, extra, method in (
            ("a2a_token_at_mcp_refused", self.sender, "/mcp", RPC, MCP_HEADERS, None),
            ("mcp_direct_gateway_bypass_refused", mcp_input, "/mcp", RPC, MCP_HEADERS, None),
            ("mcp_token_passthrough_to_backend_refused", mcp_input, "/downstream", None, {}, "GET"),
            ("mcp_token_at_a2a_refused", mcp_input, MESSAGE_SEND, body, headers, None),
        ):
            result = self.probe("request", endpoint=BASE + endpoint, bearer=bearer, body=payload, headers=extra, method=method)
            self.fixture.record(name, result["http_status"] in (401, 403) and not result["completed"])

    def mcp_denials(self):
        fixture = self.fixture
        for case in ("wrong-tool", "wrong-scope", "foreign-resource", "missing-gateway", "foreign-task", "spent-task"):
            self.restart_fixture(case)
            result = self.invoke()
            label = case.replace("-", "_")
            fixture.record("real_mcp_" + label + "_refused", refused(result))
            events = self.traces()
            fixture.record("real_mcp_denial_is_audited_" + label, any(value["stage"] == "mcp" and value["decision"] == "deny" for value in events))
            if case == "spent-task":
                fixture.record("mcp_task_is_exercised_once", sum(value["stage"] == "downstream" and value["decision"] == "allow" for value in events) == 1)

    def forked_child(self):
        fixture = self.fixture
        self.restart_fixture()
        mcp_input = self.input_token("agent-b", "agent-mcp-api", INVOICE_READ)
        child = self.probe("request", endpoint=BASE + "/mcp", bearer=mcp_input, body=RPC,
                           headers={**MCP_HEADERS, "traceparent": self.headers["traceparent"], "X-Fixture-Task": "parent-task-is-not-authority"}, fork=True)
        fixture.record("forked_child_cannot_inherit_gateway_authority", refused(child))
        fixture.record("forked_child_is_a_separate_untrusted_trace", bool(self.traces()) and all(value["trace_id"] != self.untrusted_trace for value in self.traces()))
        fixture.report["child_execution_coverage"] = "incomplete: independently forked bypass client observed; no general child-agent execution instrumentation"

    def collector_outage(self):
        self.restart_fixture("collector-outage")
        result = self.invoke()
        events = self.traces()
        self.fixture.record("collector_loss_is_visible_and_does_not_grant", result["http_status"] == 503 and any(value["coverage"] == "incomplete" for value in events)
                            and not any(value["stage"] in ("exchange", "downstream") and value["decision"] == "allow" for value in events))

    def patch_grant(self, label, spec):
        self.fixture.patch("hankoresourceserver", "agent-mcp-api", {"spec": spec})
        self.wait(label, lambda: self.fixture.iam_reconciled("hankoresourceserver", "agent-mcp-api"), 180)

    def expired_grant(self, original):
        fixture = self.fixture
        short = copy.deepcopy(original)
        next(value for value in short["permissions"] if value.get("delegation"))["delegation"]["maxTTLSeconds"] = 2
        self.patch_grant("short native agent grant", short)
        current = fixture.client("managed", "agent-mcp-api")
        current_document = json.loads(current["attributes"][OAUTH_BOUNDED_DELEGATION_V1])
        fixture.record("short_agent_grant_read_back", all(value["maxTTLSeconds"] == 2 for value in current_document["grants"]))
        self.refresh_policy_revision()
        self.restart_fixture("expired")
        fixture.record("real_expired_mcp_token_refused", refused(self.invoke()))
        self.patch_grant("restored native agent grant", original)
        self.refresh_policy_revision()
        self.restart_fixture()
        fixture.record("trusted_adapter_restart_uses_fresh_evidence", self.invoke()["completed"] is True)

    def exchange_faults(self, profile):
        fixture = self.fixture
        # The proxy sees the broker's socket peer, independently of request headers.
        # Minting the A2A caller token happens in another pod and remains available.
        peer = fixture.get("pod", "delegation-resource")["status"]["podIP"]
        for action in ("deny", "lost-ack"):
            label = action.replace("-", "_")
            fixture.control("keycloak", {"method": "POST", "path": "/realms/managed/protocol/openid-connect/token",
                            "oauth_grant": "urn:ietf:params:oauth:grant-type:token-exchange", "client_ip": peer, "action": action}, reset=True)
            try:
                result = self.invoke()
                state = fixture.await_fault("keycloak")
                fixture.record(profile + "_agent_exchange_" + label + "_fails_closed", refused(result) and state["fault_matches"] == 1)
                if action == "lost-ack":
                    fixture.record(profile + "_agent_lost_response_was_accepted_once", state["upstream_status"] == 200)
            finally:
                fixture.control("keycloak", None)
            fixture.record(profile + "_agent_fresh_task_recovers_after_" + label, self.invoke()["completed"] is True)

    def enable_task_authority(self, original):
        fixture, wait = self.fixture, self.wait
        # Task authorization is opt-in. The trusted issuer and recipient have
        # separate credentials; neither identity is selected from an A2A payload.
        task_audience = {"name": "task-endpoint", "claim": "aud", "value": "bounded-delegation-task-context",
                         "addToIDToken": False, "addToAccessToken": True, "addToUserInfo": False}
        authority = {"apiVersion": "hanko.sh/v1alpha1", "kind": "HankoServiceAccount", "metadata": {"name": "task-authority", "namespace": "auth"},
                     "spec": {"realmRef": "managed", "clientID": "task-authority", "authentication": {"mode": "Secret"},
                              "tokenClaims": [task_audience]}}
        fixture.apply_approved(authority)
        wait("trusted task authority", lambda: fixture.ready("hankoserviceaccount", "task-authority"), 180)
        authority_native = fixture.client("managed", "task-authority")
        # Configure the recipient through its typed contract. An administrator
        # mapper outside that contract makes the managed application's observation
        # incomplete and invalidates later authorization plans.
        application = fixture.get("hankoapplication", "agent-mcp-api")
        claims = application["spec"].get("tokenClaims", []) + [task_audience]
        fixture.patch("hankoapplication", "agent-mcp-api", {"spec": {"tokenClaims": claims}})
        wait("task recipient audience mapper", lambda: fixture.iam_reconciled("hankoapplication", "agent-mcp-api"), 180)
        native_realm = fixture.api("GET", "/admin/realms/managed")
        task_attributes = {"oauth.bounded-delegation.task.profile": "task-bound-software",
                           "oauth.bounded-delegation.task.issuer": json.dumps({"id": authority_native["id"], "attribute": "@keycloak.client.uuid", "value": authority_native["id"]})}
        fixture.api("PUT", "/admin/realms/managed", {"attributes": {**native_realm.get("attributes", {}), **task_attributes}})
        capability = fixture.api("GET", "/realms/managed/bounded-delegation/task-context")
        fixture.record("native_task_capability_is_explicit", capability.get("enabled") is True and capability.get("stateStore") == "database"
                       and capability.get("contract") == "bounded-delegation/task-reference-v1")
        fixture.apply({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "agent-task-recipient", "namespace": "auth"},
                       "stringData": {"client_secret": fixture.native_secret("agent-mcp-api")}})
        fixture.secret_value("task-authority")
        self.config["data"].update({"task-authority.json": json.dumps({"client_id": "task-authority", "client_secret_path": "/authority/client_secret"}),
                                    "task-recipient.json": json.dumps({"client_id": "agent-mcp-api", "client_secret_path": "/recipient/client_secret"})})
        for name, secret_name in (("authority", "hanko-sa-task-authority"), ("recipient", "agent-task-recipient")):
            mount_secret(self.spec, name, secret_name)
        task_spec = copy.deepcopy(original)
        next(value for value in task_spec["permissions"] if value.get("delegation"))["delegation"]["taskAuthorization"] = "required"
        self.patch_grant("issuer-controlled task grant", task_spec)
        task_document = json.loads(self.refresh_policy_revision())
        fixture.record("task_intent_has_legacy_refusal_wire_guard", task_document["version"] == 2 and task_document["profile"] == "task-bound-software")
        self.settings["agentic"]["taskAuthorization"] = {"authorityClient": "task-authority", "authorityCredentials": "/fixture/task-authority.json",
                                                         "recipientCredentials": "/fixture/task-recipient.json", "audienceID": self.mcp["id"], "grant": "delegated-read"}
        self.restart_fixture()
        fixture.record("task_bound_a2a_native_mcp_online_read_allowed", self.invoke()["completed"] is True)
        return task_spec

    def task_refusals(self):
        fixture = self.fixture
        for case in ("invalid-approval", "approval-replay", "cancelled-task"):
            self.restart_fixture(case)
            result = self.invoke()
            label = case.replace("-", "_")
            fixture.record("native_task_" + label + "_refused", refused(result))
            fixture.record("native_task_refusal_has_no_backend_effect_" + label, not backend_allowed(self.traces()))
        self.restart_fixture()
        peer = fixture.get("pod", "delegation-resource")["status"]["podIP"]
        fixture.control("keycloak", {"method": "POST", "path": "/realms/managed/bounded-delegation/task-context/check", "client_ip": peer, "action": "deny"}, reset=True)
        try:
            result = self.invoke()
            fixture.await_fault("keycloak")
            fixture.record("online_task_authority_outage_denies_operation", refused(result))
            fixture.record("online_task_authority_outage_has_no_backend_effect", not backend_allowed(self.traces()))
        finally:
            fixture.control("keycloak", None)
        fixture.record("online_task_authority_recovers_with_fresh_inputs", self.invoke()["completed"] is True)

    def withdraw_task_grant(self, original, task_spec):
        fixture = self.fixture
        # Revoke the task grant, retain actor guards, and wait the old maximum lifetime
        # before demonstrating an explicit opt-out. No parser rewrites old documents.
        withdrawn = copy.deepcopy(task_spec)
        withdrawn["permissions"] = [value for value in withdrawn["permissions"] if not value.get("delegation")]
        self.patch_grant("withdrawn task delegation", withdrawn)
        self.restart_fixture()
        fixture.record("withdrawn_agent_task_grant_stops_new_issuance", refused(self.invoke()))
        time.sleep(32)
        self.patch_grant("explicit software delegation rollback", original)
        raw_document = self.refresh_policy_revision()
        fixture.record("software_delegation_rollback_retains_original_wire", json.loads(raw_document)["version"] == 1 and "profile" not in json.loads(raw_document))
        self.settings["agentic"].pop("taskAuthorization")
        self.restart_fixture()
        fixture.record("software_delegation_survives_task_opt_out", self.invoke()["completed"] is True)
        return withdrawn

    def backend_rebound(self, current_actor):
        fixture = self.fixture
        # Recreating a referenced identity does not change this CR's generation.
        # Its previous Ready condition can still describe the old client UUID.
        current = fixture.get("hankoresourceserver", "agent-business-api")
        owned = {value["id"] for value in current.get("status", {}).get("managedObjects", {}).get("policies", [])
                 if value.get("name") == "independent-backend#clients"}
        policies = fixture.api("GET", f'/admin/realms/managed/clients/{self.backend["id"]}/authz/resource-server/policy/client?first=0&max=129')
        if not isinstance(policies, list) or len(policies) >= 129:
            raise ValueError("Agent backend policy read-back is unbounded")
        return len(owned) == 1 and any(value.get("id") in owned and value.get("clients") == [current_actor["id"]] for value in policies)

    def recreate_identity(self, manifests, original, withdrawn):
        fixture, wait = self.fixture, self.wait
        # Recreate the actual software CR only after withdrawing its delegation.
        # Old signed input evidence must not follow the reusable Kubernetes name.
        old_actor = self.input_token("agent-b", "agent-mcp-api", INVOICE_READ)
        old_identity = fixture.get("hankoserviceaccount", "agent-b")["metadata"]["uid"]
        old_client = fixture.client("managed", "agent-b")["id"]
        self.patch_grant("withdrawal before identity recreation", withdrawn)
        fixture.kubectl("delete", "hankoserviceaccount", "agent-b", "-n", "auth", "--wait=true", "--timeout=180s")
        replacement = next(copy.deepcopy(value) for value in manifests if value["kind"] == "HankoServiceAccount" and value["metadata"]["name"] == "agent-b")
        fixture.apply_approved(replacement)
        wait("recreated agent software identity", lambda: fixture.ready("hankoserviceaccount", "agent-b"), 180)
        current_actor = fixture.client("managed", "agent-b")
        fixture.record("same_agent_name_has_new_kubernetes_and_native_identities",
                       fixture.get("hankoserviceaccount", "agent-b")["metadata"]["uid"] != old_identity and current_actor["id"] != old_client)
        fixture.patch("hankoresourceserver", "agent-mcp-api", {"spec": original})
        for name in ("agent-mcp-api", "agent-business-api"):
            wait("current recreated agent authorization", lambda name=name: fixture.iam_reconciled("hankoresourceserver", name), 180)
        wait("backend policy bound to recreated agent UUID", lambda: self.backend_rebound(current_actor), 180)
        fixture.record("backend_policy_has_current_agent_identity", self.backend_rebound(current_actor))
        result = self.probe("exchange", client="agent-b", audience="agent-mcp-api", actor=old_actor,
                            subject=self.input_token("agent-a", "agent-mcp-api", INVOICE_READ), private_secret=fixture.secret_value("agent-b"))
        fixture.record("recreated_agent_cannot_reuse_old_signed_input", 400 <= result["http_status"] < 500 and not result["issued"])
        self.settings["agentic"]["actorSubject"] = fixture.api("GET", f'/admin/realms/managed/clients/{current_actor["id"]}/service-account-user')["id"]
        self.refresh_policy_revision()
        self.restart_fixture()
        fixture.record("fresh_agent_evidence_works_after_explicit_rebind", self.invoke()["completed"] is True)

    def operator_independence(self):
        fixture = self.fixture
        if fixture.ha_only:
            fixture.agentic_leader_turnover()
            fixture.record("agent_flow_survives_actual_operator_leader_turnover", self.invoke()["completed"] is True)
        fixture.stop_operator()
        fixture.record("operator_is_not_a_runtime_token_broker", self.invoke()["completed"] is True)
        fixture.start_operator()
        fixture.record("agent_flow_recovers_after_operator_restart", self.invoke()["completed"] is True)


def qualify(fixture, wait):
    run = AgenticRun(fixture, wait)
    manifests = run.apply_identities()
    run.prepare_fixture()
    run.restart_fixture()
    run.sender = run.input_token("agent-a", "agent-b-ingress", "tasks#invoke")
    measurements, exchange_measurements = run.sample_flows()
    run.protocol_refusals()
    run.mcp_denials()
    run.forked_child()
    run.collector_outage()
    original = fixture.get("hankoresourceserver", "agent-mcp-api")["spec"]
    run.expired_grant(original)
    run.exchange_faults("software")
    task_spec = run.enable_task_authority(original)
    run.exchange_faults("task")
    run.task_refusals()
    withdrawn = run.withdraw_task_grant(original, task_spec)
    run.recreate_identity(manifests, original, withdrawn)
    run.operator_independence()
    fixture.report["agentic"] = {"a2a": "1.0", "mcp": "2025-11-25", "profile": "software-v1", "task_bound_jwt": True, "profiles": ["software-v1", "task-bound-software"],
        "samples": len(measurements), "e2e_ms": {"p50": statistics.median(measurements), "p95": max(measurements)},
        "exchange_samples": len(exchange_measurements),
        "exchange_ms": {"p50": statistics.median(exchange_measurements), "p95": max(exchange_measurements)},
        "audiences": 3, "telemetry": "OTLP JSON over verified TLS; process-local test sink; allowlisted decision spans",
        "limitations": ["three sequential synthetic samples are not load qualification", "single Keycloak node", "gateway-local task records", "no production collector or child-agent execution coverage claim"]}
