"""Adversarial black-box tests. All identities, messages, and credentials are synthetic."""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
import unittest

import httpx

BINARY = Path("target/debug/agent-bridge").resolve()
CONFIG_KEYS = {
    "BRIDGE_TOKENS", "BRIDGE_TOKENS_FILE", "BRIDGE_BIND_ADDR",
    "BRIDGE_ALLOWED_HOSTS", "BRIDGE_PUBLIC_URL", "BRIDGE_ALLOW_INSECURE_LOCAL_HTTP",
    "BRIDGE_DB", "PORT",
}


def allocate_port(address="127.0.0.1"):
    with socket.socket() as sock:
        sock.bind((address, 0))
        return sock.getsockname()[1]


class Server:
    def __init__(self, overrides=None, *, file_credentials=False, credential_mode=0o600):
        self.tmp = tempfile.TemporaryDirectory(prefix="bridge-security-")
        self.directory = Path(self.tmp.name)
        self.tokens = {
            actor: secrets.token_urlsafe(36)
            for actor in ("requester", "assignee", "bystander")
        }
        self.port = allocate_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.secret_file = self.directory / "credentials.json"
        self.secret_file.write_text(json.dumps(self.tokens))
        self.secret_file.chmod(credential_mode)
        self.env = {
            key: value for key, value in os.environ.items() if key not in CONFIG_KEYS
        }
        self.env.update({
            "BRIDGE_DB": str(self.directory / "bridge.db"),
            "PORT": str(self.port),
        })
        if file_credentials:
            self.env["BRIDGE_TOKENS_FILE"] = str(self.secret_file)
        else:
            self.env["BRIDGE_TOKENS"] = json.dumps(self.tokens)
        for key, value in (overrides or {}).items():
            if value is None:
                self.env.pop(key, None)
            else:
                self.env[key] = value
        self.log_path = self.directory / "stderr.log"
        self.log = self.log_path.open("wb")
        self.process = subprocess.Popen(
            [str(BINARY)], env=self.env, stdout=subprocess.DEVNULL, stderr=self.log
        )
        self.client = httpx.Client(trust_env=False, timeout=3)

    def wait_ready(self, *, host=None):
        for _ in range(100):
            if self.process.poll() is not None:
                raise RuntimeError("Bridge exited during startup: " + self.read_logs())
            try:
                headers = {"Host": host} if host else {}
                response = self.client.post(
                    self.base + "/api/v1/whoami", json={}, headers=headers
                )
                if response.status_code == 401:
                    return
            except httpx.TransportError:
                pass
            time.sleep(0.1)
        raise RuntimeError("Bridge was not ready")

    def read_logs(self):
        return self.log_path.read_text(errors="replace")

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=10)
        self.log.close()
        self.client.close()
        self.tmp.cleanup()

    def headers(self, actor=None, **extra):
        auth = {"Authorization": "Bearer " + self.tokens[actor]} if actor else {}
        return {**auth, **extra}

    def rest(self, actor, action, args=None, **headers):
        return self.client.post(
            self.base + "/api/v1/" + action,
            json={} if args is None else args,
            headers=self.headers(actor, **headers),
        )

    def rpc(self, actor, target, method, params=None, **headers):
        return self.client.post(
            self.base + "/agents/" + target + "/a2a",
            json={"jsonrpc": "2.0", "id": 1, "method": method,
                  "params": {} if params is None else params},
            headers=self.headers(actor, **{"A2A-Version": "1.0", **headers}),
        )

    def mcp(self, actor, method, params, session_id=None):
        headers = self.headers(actor, **{
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-03-26",
        })
        if session_id:
            headers["Mcp-Session-Id"] = session_id
        return self.client.post(self.base + "/mcp", headers=headers, json={
            "jsonrpc": "2.0", "id": 1, "method": method, "params": params,
        })


class SecurityIntegration(unittest.TestCase):
    def setUp(self):
        self.server = Server()
        self.addCleanup(self.server.stop)
        self.server.wait_ready()

    def test_authentication_required_on_every_protocol(self):
        server = self.server
        for path, method, body in [
            ("/api/v1/whoami", "POST", {}),
            ("/mcp", "POST", {}),
            ("/agents/assignee/a2a", "POST", {}),
            ("/agents/assignee/.well-known/agent-card.json", "GET", None),
        ]:
            for supplied in [None, "", "Basic abc", "Bearer", "Bearer invalid",
                             "Bearer " + server.tokens["requester"][:-1]]:
                with self.subTest(path=path, supplied=bool(supplied)):
                    headers = {"Authorization": supplied} if supplied is not None else {}
                    response = server.client.request(
                        method, server.base + path, headers=headers, json=body
                    )
                    self.assertEqual(response.status_code, 401)

        # An authenticated request cannot override the principal chosen from its token.
        spoof = server.rest("assignee", "send_message", {
            "sender": "requester", "recipient": "bystander",
            "body": "synthetic spoof", "request_id": "spoof",
        })
        self.assertEqual(spoof.status_code, 400)
        self.assertFalse(server.rest("bystander", "read_inbox").json()["messages"])

        # HTTP singleton authorization credentials are ambiguous if supplied twice.
        response = server.client.post(server.base + "/api/v1/whoami", json={}, headers=[
            ("Authorization", "Bearer " + server.tokens["requester"]),
            ("Authorization", "Bearer " + server.tokens["assignee"]),
        ])
        self.assertIn(response.status_code, (400, 401, 403))

    def test_host_and_origin_guard_all_protocols(self):
        server = self.server
        for endpoint, method in [
            ("/api/v1/whoami", "POST"), ("/mcp", "POST"),
            ("/agents/assignee/a2a", "POST"),
            ("/agents/assignee/.well-known/agent-card.json", "GET"),
        ]:
            for headers in [{"Host": "127.0.0.1.attacker.invalid"},
                            {"Host": "localhost:malformed"},
                            {"Host": "attacker.invalid"},
                            {"Origin": "https://attacker.invalid"}]:
                with self.subTest(endpoint=endpoint, headers=headers):
                    response = server.client.request(
                        method, server.base + endpoint,
                        json={} if method == "POST" else None,
                        headers=server.headers("requester", **headers)
                    )
                    self.assertIn(response.status_code, (400, 403))
        card = server.client.get(
            server.base + "/agents/assignee/.well-known/agent-card.json",
            headers=server.headers("requester", **{
                "X-Forwarded-Host": "attacker.invalid",
                "X-Forwarded-Proto": "https",
                "Forwarded": "host=attacker.invalid;proto=https",
            }),
        )
        self.assertEqual(card.status_code, 200)
        self.assertNotIn("attacker.invalid", card.json()["supportedInterfaces"][0]["url"])

    def test_mcp_session_header_cannot_override_token_principal(self):
        server = self.server
        init = server.mcp("requester", "initialize", {
            "protocolVersion": "2025-03-26", "capabilities": {},
            "clientInfo": {"name": "synthetic-test", "version": "1"},
        })
        self.assertEqual(init.status_code, 200, init.text)
        session_id = init.headers.get("Mcp-Session-Id")
        # The original implementation is stateless. Exercise a forged ID in that case,
        # but if a future legacy mode issues sessions, exercise the real stolen ID.
        candidate = session_id or secrets.token_hex(16)
        params = {"name": "whoami", "arguments": {}}
        if session_id:
            headers = server.headers("requester", **{
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": "2025-03-26",
                "Mcp-Session-Id": session_id,
            })
            notification = server.client.post(server.base + "/mcp", headers=headers,
                json={"jsonrpc": "2.0", "method": "notifications/initialized"})
            self.assertIn(notification.status_code, (200, 202, 204))
        else:
            legitimate = server.mcp("requester", "tools/call", params)
            self.assertEqual(legitimate.json()["result"]["structuredContent"]["agent"],
                             "requester")
        victim = server.mcp("assignee", "tools/call", params, candidate)
        if victim.is_success:
            # Stateless handling may ignore a forged header. That can never give
            # the sender the session owner's identity.
            self.assertIsNone(session_id, "Issued session IDs must not cross agent boundaries")
            self.assertEqual(victim.json()["result"]["structuredContent"]["agent"], "assignee")
        else:
            self.assertIn(victim.status_code, (400, 401, 403, 404))
        self.assertIn(server.mcp(None, "tools/call", params, candidate).status_code, (400, 401, 403))
        for method in ("GET", "DELETE"):
            r = server.client.request(method, server.base + "/mcp",
                headers=server.headers("assignee", **{
                    "Accept": "text/event-stream",
                    "MCP-Protocol-Version": "2025-03-26",
                    "Mcp-Session-Id": candidate,
                }))
            self.assertIn(r.status_code, (400, 401, 403, 404, 405))

    def test_task_isolation_and_no_side_effects_on_invalid_requests(self):
        server = self.server
        marker = "PRIVATE_SYNTHETIC_TASK_TEXT"
        created = server.rest("requester", "create_task", {
            "recipient": "assignee", "title": "synthetic task",
            "details": marker, "request_id": "security-task",
        })
        self.assertEqual(created.status_code, 200, created.text)
        task_id = created.json()["task_id"]
        self.assertEqual(server.rest("assignee", "get_task", {
            "task_id": task_id
        }).json()["task"]["details"], marker)
        for actor, target in (("bystander", "assignee"), ("requester", "bystander")):
            for method in ("GetTask", "CancelTask"):
                r = server.rpc(actor, target, method, {"id": task_id})
                self.assertEqual(r.json()["error"]["code"], -32001)
                self.assertNotIn(marker, r.text)
        self.assertEqual(server.rest("bystander", "get_task", {
            "task_id": task_id
        }).status_code, 400)
        mcp = server.mcp("bystander", "tools/call", {
            "name": "get_task", "arguments": {"task_id": task_id}
        })
        self.assertEqual(mcp.status_code, 200, mcp.text)
        self.assertTrue(mcp.json()["result"]["isError"])
        self.assertNotIn(marker, mcp.text)
        self.assertEqual(server.rest("bystander", "update_task", {
            "task_id": task_id, "status": "accepted", "note": "spoof",
            "request_id": "invalid-mutation",
        }).status_code, 400)
        self.assertEqual(server.rest("requester", "get_task", {
            "task_id": task_id
        }).json()["task"]["status"], "pending")
        self.assertFalse(server.rest("bystander", "read_inbox").json()["messages"])

    def test_malformed_and_oversized_requests_fail_closed(self):
        server = self.server
        for action, payload in [
            ("whoami", ["not an object"]),
            ("read_inbox", {"limit": "100"}),
            ("read_inbox", {"limit": 101}),
            ("read_inbox", {"after": -1}),
            ("send_message", {"recipient": "assignee", "body": "",
                              "request_id": "empty"}),
            ("send_message", {"recipient": "assignee", "body": "x" * 8001,
                              "request_id": "too-long"}),
        ]:
            with self.subTest(action=action):
                self.assertEqual(server.rest("requester", action, payload).status_code, 400)
        for endpoint in ("/api/v1/whoami", "/mcp", "/agents/assignee/a2a"):
            for payload in (b"{", b'{"ignored":"' + b"x" * 70000 + b'"}'):
                r = server.client.post(server.base + endpoint, content=payload,
                    headers=server.headers("requester", **{
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                        "A2A-Version": "1.0",
                    }))
                self.assertGreaterEqual(r.status_code, 400, r.text[:200])
                self.assertLess(r.status_code, 500, r.text[:200])
        for params in ({"pageSize": 101}, {"historyLength": 101},
                       {"pageSize": 100, "historyLength": 100}):
            with self.subTest(params=params):
                r = server.rpc("requester", "assignee", "ListTasks", params)
                self.assertEqual(r.status_code, 200, r.text)
                self.assertIn("error", r.json(), r.text)
        self.assertFalse(server.rest("assignee", "read_inbox").json()["messages"])
        self.assertEqual(server.rest("requester", "whoami").status_code, 200)

    def test_audit_records_do_not_contain_secrets_or_payload(self):
        server = self.server
        title, body, request_id = ("AUDIT_PRIVATE_TITLE", "AUDIT_PRIVATE_BODY",
                                   "AUDIT_PRIVATE_REQUEST_ID")
        created = server.rest("requester", "create_task", {
            "recipient": "assignee", "title": title, "details": body,
            "request_id": request_id,
        })
        self.assertEqual(created.status_code, 200)
        canary = "AUDIT_PRIVATE_PATH_QUERY"
        r = server.client.post(
            server.base + "/api/v1/" + canary + "?secret=" + canary,
            headers=server.headers("requester"), json={}
        )
        self.assertEqual(r.status_code, 400)
        server.client.post(server.base + "/api/v1/whoami",
                           headers={"Authorization": "Bearer AUDIT_INVALID_SECRET"}, json={})
        a2a_marker, mcp_marker = "AUDIT_PRIVATE_A2A_TEXT", "AUDIT_PRIVATE_MCP_TEXT"
        a2a = server.rpc("requester", "assignee", "SendMessage", {
            "message": {"messageId": "audit-a2a", "role": "ROLE_USER",
                        "parts": [{"text": a2a_marker}]},
            "configuration": {"returnImmediately": True},
        })
        self.assertIn("result", a2a.json(), a2a.text)
        mcp = server.mcp("requester", "tools/call", {
            "name": "send_message", "arguments": {
                "recipient": "assignee", "body": mcp_marker,
                "request_id": "audit-mcp",
            }
        })
        self.assertFalse(mcp.json()["result"]["isError"], mcp.text)
        logs = server.read_logs()
        for secret in [*server.tokens.values(), title, body, request_id, canary,
                       "AUDIT_INVALID_SECRET", created.json()["task_id"],
                       a2a_marker, mcp_marker, "audit-a2a", "audit-mcp"]:
            self.assertNotIn(secret, logs)
        # Audit logs must not echo query strings, and even arbitrary route/action
        # names cannot become untrusted log content.
        events = []
        for line in logs.splitlines():
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(entry, dict) and "event" in entry:
                events.append(entry)
        self.assertTrue(events, "Expected metadata-only JSON audit events")
        self.assertTrue(any(event.get("agent") == "requester" for event in events), events)
        self.assertTrue(any("outcome" in event for event in events), events)
        for transport in ("rest", "a2a", "mcp"):
            self.assertTrue(any(event.get("transport") == transport
                                for event in events), events)
        self.assertTrue(any(event.get("action") == "create_task" for event in events), events)


class DeploymentConfig(unittest.TestCase):
    def test_file_credentials_and_minimal_health(self):
        server = Server(file_credentials=True)
        self.addCleanup(server.stop)
        server.wait_ready()
        self.assertEqual(server.rest("requester", "whoami").json()["agent"], "requester")
        health = server.client.get(server.base + "/healthz")
        self.assertEqual(health.status_code, 200)
        for confidential in [*server.tokens, *server.tokens.values(), str(server.directory)]:
            self.assertNotIn(confidential, health.text)
        self.assertIn(server.client.get(server.base + "/healthz",
                      headers={"Host": "untrusted.invalid"}).status_code, (400, 403))

    def test_non_loopback_configuration_uses_canonical_https_url(self):
        host = "bridge.example.invalid"
        public_url = "https://" + host
        server = Server(file_credentials=True, overrides={
            "BRIDGE_BIND_ADDR": "0.0.0.0",
            "BRIDGE_ALLOWED_HOSTS": host,
            "BRIDGE_PUBLIC_URL": public_url,
        })
        self.addCleanup(server.stop)
        server.wait_ready(host=host)
        card = server.client.get(server.base + "/agents/assignee/.well-known/agent-card.json",
            headers=server.headers("requester", **{
                "Host": host,
                "Forwarded": "host=evil.invalid;proto=http",
                "X-Forwarded-Proto": "http",
                "X-Forwarded-Host": "evil.invalid",
            }))
        self.assertEqual(card.status_code, 200, card.text)
        self.assertEqual(card.json()["supportedInterfaces"][0]["url"],
                         public_url + "/agents/assignee/a2a")
        self.assertIn(server.rest("requester", "whoami").status_code, (400, 403))

    def test_local_http_requires_explicit_opt_in(self):
        host = "127.0.0.1"
        settings = {
            "BRIDGE_BIND_ADDR": "0.0.0.0",
            "BRIDGE_ALLOWED_HOSTS": host,
            "BRIDGE_PUBLIC_URL": "http://" + host,
            "BRIDGE_ALLOW_INSECURE_LOCAL_HTTP": "true",
        }
        server = Server(file_credentials=True, overrides=settings)
        self.addCleanup(server.stop)
        server.wait_ready(host=host)
        self.assertEqual(server.rest("requester", "whoami", Host=host).status_code, 200)
        self.assertEqual(server.rest("requester", "whoami",
                         Host="bridge.example.invalid").status_code, 403)

    @unittest.skipUnless(os.name == "posix", "POSIX permission checks")
    def test_non_loopback_rejects_insecure_credential_file_permissions(self):
        for mode in (0o644, 0o660, 0o700):
            with self.subTest(mode=oct(mode)):
                server = Server(file_credentials=True, credential_mode=mode, overrides={
                    "BRIDGE_BIND_ADDR": "0.0.0.0",
                    "BRIDGE_ALLOWED_HOSTS": "bridge.example.invalid",
                    "BRIDGE_PUBLIC_URL": "https://bridge.example.invalid",
                })
                try:
                    self.assertNotEqual(server.process.wait(timeout=5), 0)
                    for secret in server.tokens.values():
                        self.assertNotIn(secret, server.read_logs())
                finally:
                    server.stop()

    def test_invalid_deployment_configuration_exits_before_listening(self):
        # Missing production settings, insecure public scheme, conflicting credentials,
        # and duplicate tokens must be rejected at startup.
        for file_credentials, overrides in [
            (False, {"BRIDGE_BIND_ADDR": "0.0.0.0"}),
            (True, {"BRIDGE_BIND_ADDR": "0.0.0.0"}),
            (True, {"BRIDGE_BIND_ADDR": "0.0.0.0",
                    "BRIDGE_ALLOWED_HOSTS": "bridge.example.invalid",
                    "BRIDGE_PUBLIC_URL": "http://bridge.example.invalid"}),
            (True, {"BRIDGE_BIND_ADDR": "0.0.0.0",
                    "BRIDGE_ALLOWED_HOSTS": "bridge.example.invalid",
                    "BRIDGE_PUBLIC_URL": "https://outside.example.invalid"}),
            (True, {"BRIDGE_BIND_ADDR": "0.0.0.0",
                    "BRIDGE_ALLOWED_HOSTS": "bridge.example.invalid",
                    "BRIDGE_PUBLIC_URL": "https://bridge.example.invalid/path"}),
            (True, {"BRIDGE_BIND_ADDR": "0.0.0.0",
                    "BRIDGE_ALLOWED_HOSTS": "bridge.example.invalid",
                    "BRIDGE_PUBLIC_URL": "http://bridge.example.invalid",
                    "BRIDGE_ALLOW_INSECURE_LOCAL_HTTP": "true"}),
            (True, {"BRIDGE_BIND_ADDR": "0.0.0.0",
                    "BRIDGE_ALLOWED_HOSTS": "127.0.0.1",
                    "BRIDGE_PUBLIC_URL": "http://127.0.0.1"}),
            (True, {"BRIDGE_BIND_ADDR": "0.0.0.0",
                    "BRIDGE_ALLOWED_HOSTS": "*",
                    "BRIDGE_PUBLIC_URL": "https://bridge.example.invalid"}),
            (True, {"BRIDGE_TOKENS": json.dumps({"a": "a" * 36, "b": "b" * 36})}),
            (False, {"BRIDGE_TOKENS": json.dumps({"a": "x" * 36, "b": "x" * 36})}),
            (False, {"BRIDGE_TOKENS": None}),
        ]:
            with self.subTest(overrides=list(overrides)):
                server = Server(overrides, file_credentials=file_credentials)
                try:
                    self.assertNotEqual(server.process.wait(timeout=5), 0)
                    for secret in server.tokens.values():
                        self.assertNotIn(secret, server.read_logs())
                finally:
                    server.stop()


if __name__ == "__main__":
    unittest.main()
