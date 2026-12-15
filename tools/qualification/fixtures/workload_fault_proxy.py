"""Disposable external HTTPS fault harness; never packaged with the operator.

Forwards caller authority unchanged. It retains only request counts and boolean
fault decisions. Control is reached by the administrator's port-forward, and the
fixture's disposable namespace is not a production trust boundary.
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
from pathlib import Path
import socket
import ssl
import threading
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen

APPLICATION_JSON = "application/json"


LOCK = threading.Lock()
WRITES = ("POST", "PUT", "PATCH", "DELETE")
STATE = {"rule": None, "blocked": False, "triggered": False, "counts": {}, "attempted_counts": {}, "metadata_activations": {}, "upstream_status": None, "traffic": {}, "credential_reads": {}}


def source_matches(rule, peer):
    # The socket peer is observed by the external proxy, never a caller header.
    # Source identities remain private control data, excluded from reports.
    return not rule or "client_ip" not in rule or bool(peer) and peer == rule["client_ip"]


def count_peer(key, peer, route):
    if peer:
        counts = STATE.setdefault(key, {}).setdefault(peer, {})
        counts[route] = counts.get(route, 0) + 1


def track_document(method, path, body, status, peer):
    """Private, bounded observation of accepted journal changes, under LOCK."""
    track = STATE.get("track_document")
    if not track or method != "PUT" or path.split("?")[0] != track["path"] or not 200 <= status < 300:
        return
    try:
        raw = json.loads(body)["attributes"][track["attribute"]]
        document = json.loads(raw)
        phase = document.get("phase")
        if phase not in ("Prepared", "Applied", "Verified", "Committed"):
            phase = "unknown"
        digest = hashlib.sha256(raw.encode()).hexdigest()
    except (ValueError, TypeError, KeyError, AttributeError):
        phase, digest = "unknown", "invalid"
    if digest == STATE.get("last_document_digest"):
        return
    transitions = STATE.setdefault("document_transitions", [])
    if len(transitions) >= 128:
        STATE["document_transitions_overflow"] = True
        return
    transitions.append({"phase": phase, "digest": digest, "peer": peer})
    STATE["last_document_digest"] = digest


def persisted_application_create(method, path, status):
    route = urlsplit(path)
    parts = route.path.strip("/").split("/")
    dry_run = any("All" in value.split(",") for value in parse_qs(route.query).get("dryRun", []))
    return (status == 201 and method in ("POST", "PATCH") and not dry_run and len(parts) in (6, 7)
            and parts[0:2] == ["apis", "hanko.sh"] and parts[3] == "namespaces" and parts[5] == "hankoapplications")


def increment(counts, key):
    counts[key] = counts.get(key, 0) + 1


def grant_matches(rule, body):
    # Match a bounded discriminator only; never retain form values/tokens.
    grant = rule["oauth_grant"]
    if grant not in ("client_credentials", "urn:ietf:params:oauth:grant-type:uma-ticket",
                     "urn:ietf:params:oauth:grant-type:token-exchange"):
        return False
    try:
        return parse_qs(body.decode("utf-8"), max_num_fields=24).get("grant_type") == [grant]
    except ValueError:
        return False


def step_matches(rule, body):
    try:
        value = json.loads(body).get("metadata", {}).get("annotations", {}).get(
            rule.get("annotation", "hanko.sh/workload-auth-transition"), "{}")
        return json.loads(value).get("step") == rule["step"]
    except (ValueError, TypeError, AttributeError):
        return False


def json_path_matches(rule, body):
    try:
        value = json.loads(body)
        for key in rule["json_path"]:
            value = value[key]
        return value == rule["equals"]
    except (ValueError, TypeError, KeyError, IndexError):
        return False


def document_matches(rule, body):
    try:
        value = json.loads(json.loads(body)["attributes"][rule["document_attribute"]])
        return value.get("phase") == rule["phase"]
    except (ValueError, TypeError, KeyError, AttributeError):
        return False


BODY_MATCHERS = (("oauth_grant", grant_matches), ("step", step_matches),
                 ("json_path", json_path_matches), ("document_attribute", document_matches))


def matches(rule, method, path, body):
    if not rule or method != rule["method"]:
        return False
    actual = path.split("?")[0]
    if not (actual.startswith(rule["path"]) if rule.get("path_prefix") else actual == rule["path"]):
        return False
    return all(check(rule, body) for key, check in BODY_MATCHERS if key in rule)


def control(command, body):
    with LOCK:
        if command == "POST":
            value = json.loads(body)
            STATE.update({"rule": value.get("rule"), "blocked": False, "triggered": False, "upstream_status": None, "fault_matches": 0})
            if value.get("reset_counts"):
                for key in ("counts", "attempted_counts", "metadata_activations", "traffic", "credential_reads",
                            "peer_counts", "peer_attempted_counts", "peer_requests"):
                    STATE[key] = {}
                STATE.update(document_transitions=[], last_document_digest=None, document_transitions_overflow=False)
            if "track_document" in value:
                STATE["track_document"] = value["track_document"]
                STATE["last_document_digest"] = (value["track_document"] or {}).get("initial_digest")
        return json.dumps(STATE).encode()


def observe_traffic(command, path, peer):
    """Count every relayed request, under LOCK."""
    route = path.split("?")[0]
    peers = STATE.setdefault("peer_requests", {})
    if peer:
        increment(peers, peer)
    traffic = STATE.setdefault("traffic", {})
    increment(traffic, "requests")
    if route.endswith("/protocol/openid-connect/token"):
        increment(traffic, "token_requests")
    if command == "GET" and route.endswith("/client-secret"):
        increment(traffic, "credential_read_requests")
        increment(STATE.setdefault("credential_reads", {}), route)


def select_fault(rule, peer, command, path, body):
    """Decide, under LOCK, whether this request arms or meets the active fault."""
    matched = source_matches(rule, peer) and matches(rule, command, path, body)
    if matched:
        STATE["fault_matches"] = STATE.get("fault_matches", 0) + 1
    selected = matched and not STATE["triggered"]
    blocked = STATE["blocked"] and source_matches(rule, peer)
    if selected and rule["action"] in ("deny", "conflict", "http-status"):
        STATE["triggered"] = True
        STATE["blocked"] = True
    status_fault = None
    if rule and rule["action"] == "http-status" and (selected or blocked):
        status = rule.get("status")
        retry_after = rule.get("retry_after", 1)
        if type(status) is not int or status not in (429, 503) or type(retry_after) is not int or not 1 <= retry_after <= 30:
            status, retry_after = 503, 1
        increment(STATE.setdefault("traffic", {}), "refused_requests")
        status_fault = (status, retry_after)
    return selected, blocked, status_fault


def record_metadata_activation(key, body):
    try:
        document = json.loads(json.loads(body).get("data", {}).get("workload-identity.json", "{}"))
        activation = document.get("authenticationActivation")
        if document.get("schemaVersion") == "hanko.sh/workload-runtime/v1alpha1" and activation in ("ManagedSeparately", "Federated"):
            increment(STATE.setdefault("metadata_activations", {}).setdefault(key, {}), activation)
    except (ValueError, TypeError):
        pass


def record_accepted_write(command, path, body, status, peer):
    """Private observation of an accepted write, under LOCK."""
    key = command + " " + path.split("?")[0]
    increment(STATE["counts"], key)
    count_peer("peer_counts", peer, key)
    track_document(command, path, body, status, peer)
    if persisted_application_create(command, path, status):
        increment(STATE.setdefault("traffic", {}), "kubernetes_application_creates")
    if command == "PATCH" and "/configmaps/" in path:
        record_metadata_activation(key, body)


class Proxy(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # Keep request logs out of the qualification output.

    def reply(self, status, body, content_type=APPLICATION_JSON, retry_after=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if retry_after is not None:
            self.send_header("Retry-After", str(retry_after))
        self.end_headers()
        self.wfile.write(body)

    def relay_watch(self, response, content_type):
        # Once the status and headers are sent, an upstream timeout is EOF.
        # A second HTTP response would become invalid Kubernetes event JSON.
        self.close_connection = True
        try:
            self.send_response(response.status)
            self.send_header("Content-Type", content_type)
            self.send_header("Connection", "close")
            self.end_headers()
            while chunk := response.read1(65536):
                self.wfile.write(chunk)
                self.wfile.flush()
        except Exception:
            # Keep the existing finite upstream timeout; clients resume their
            # watch/relist after disconnect. Never export exception contents.
            pass

    def refuse(self, rule, selected, blocked, status_fault):
        if status_fault:
            self.reply(status_fault[0], b"{}", retry_after=status_fault[1])
        elif blocked:
            self.reply(503, b"{}")
        elif selected and rule["action"] in ("deny", "conflict"):
            self.reply(403 if rule["action"] == "deny" else 409, b"{}")
        else:
            return False
        return True

    def relay(self, payload, peer):
        """Forward upstream; None once the response is streamed or refused."""
        # Go automatically requests gzip. This relay asks upstream for identity
        # bytes and preserves the actual media type (including Kubernetes
        # protobuf); otherwise valid token/API responses become decode errors.
        headers = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "connection", "content-length", "accept-encoding")}
        request = Request(self.server.upstream + self.path, data=payload, method=self.command, headers=headers)
        if self.command in WRITES:
            with LOCK:
                key = self.command + " " + self.path.split("?")[0]
                increment(STATE.setdefault("attempted_counts", {}), key)
                count_peer("peer_attempted_counts", peer, key)
        try:
            with urlopen(request, context=self.server.context, timeout=35) as response:
                content_type = response.headers.get("Content-Type", APPLICATION_JSON)
                if self.command == "GET" and parse_qs(urlsplit(self.path).query).get("watch") in (["true"], ["1"]):
                    self.relay_watch(response, content_type)
                    return None
                return response.status, response.read(8 * 2**20), content_type
        except HTTPError as error:
            return error.code, error.read(2**20), error.headers.get("Content-Type", APPLICATION_JSON)
        except Exception:
            self.reply(502, b"{}")
            return None

    def handle_request(self):
        size = int(self.headers.get("Content-Length", "0"))
        if size > 2**20:
            self.reply(413, b"{}")
            return
        body = self.rfile.read(size)
        if self.path == "/__fixture/control":
            self.reply(200, control(self.command, body))
            return
        peer = getattr(self, "client_address", ("",))[0]
        with LOCK:
            observe_traffic(self.command, self.path, peer)
            rule = STATE["rule"]
            selected, blocked, status_fault = select_fault(rule, peer, self.command, self.path, body)
        if self.refuse(rule, selected, blocked, status_fault):
            return
        if selected and rule["action"] == "resource-version-conflict":
            value = json.loads(body)
            value.setdefault("metadata", {})["resourceVersion"] = "1"
            body = json.dumps(value).encode()
        relayed = self.relay(body if size else None, peer)
        if relayed is None:
            return
        status, response_body, content_type = relayed
        # A conflict/rejection is not an accepted write with a lost ACK. Relay
        # it normally and keep the rule armed for the successful retry. Only
        # the explicit resource-version-conflict scenario gates a rejection.
        with LOCK:
            selected = (selected and STATE["rule"] is rule and not STATE["triggered"]
                        and (200 <= status < 300 or rule["action"] == "resource-version-conflict"))
            if self.command in WRITES and 200 <= status < 300:
                record_accepted_write(self.command, self.path, body, status, peer)
            if selected:
                STATE.update({"triggered": True, "blocked": True, "upstream_status": status})
        if selected and rule["action"] == "lost-ack":
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_RDWR)
            self.connection.close()
            return
        self.reply(status, response_body, content_type)

    do_GET = handle_request
    do_POST = handle_request
    do_PUT = handle_request
    do_PATCH = handle_request
    do_DELETE = handle_request


class FixtureServer(ThreadingHTTPServer):
    # Watch connections and concurrent API readers share the listener. The
    # stdlib backlog of five can reset legitimate requests during a burst.
    request_queue_size = 128
    daemon_threads = True


def serve(port, upstream, ca):
    server = FixtureServer(("0.0.0.0", port), Proxy)
    server.upstream = upstream
    upstream_tls = ssl.create_default_context(cafile=ca)
    upstream_tls.minimum_version = ssl.TLSVersion.TLSv1_2
    server.context = upstream_tls
    front = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    front.minimum_version = ssl.TLSVersion.TLSv1_3
    front.load_cert_chain("/tls/tls.crt", "/tls/tls.key")
    server.socket = front.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


if __name__ == "__main__":
    config = json.loads(Path("/fixture/settings.json").read_text())
    serve(config["port"], config["upstream"], config["ca"])
