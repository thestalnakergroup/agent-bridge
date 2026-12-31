"""Black-box OAuth resource-server tests with synthetic local issuer keys.

No external identity provider, cloud account, or production credentials are
accessed. The loopback listener emulates an HTTPS-terminating reverse proxy;
the configured canonical public URL remains HTTPS.
"""

import base64
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import tempfile
import time
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from test_security import Server


PUBLIC_HOST = "bridge.example.test"
PUBLIC_URL = "https://" + PUBLIC_HOST
RESOURCE = PUBLIC_URL + "/mcp"
ISSUER = "https://issuer.example.test"
SCOPE = "bridge:access"
KID = "synthetic-test-rotation-key"
SUBJECTS = {
    "synthetic-owner-subject-01": "requester",
    "synthetic-owner-subject-02": "assignee",
    "synthetic-owner-subject-03": "bystander",
}


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def encoded_json(value):
    return b64url(json.dumps(value, separators=(",", ":")).encode("utf-8"))


def unsigned_int(value):
    return b64url(value.to_bytes((value.bit_length() + 7) // 8, "big"))


def jwk_for(key, kid=KID):
    public = key.public_key().public_numbers()
    return {
        "kty": "RSA", "kid": kid, "use": "sig", "key_ops": ["verify"], "alg": "RS256",
        "n": unsigned_int(public.n), "e": unsigned_int(public.e),
    }


class OAuthFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.forged_signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def setUp(self):
        self.oauth_files = tempfile.TemporaryDirectory(prefix="bridge-oauth-test-")
        self.addCleanup(self.oauth_files.cleanup)
        path = Path(self.oauth_files.name)
        self.jwks = path / "jwks.json"
        self.subjects = path / "subjects.json"
        self.jwks.write_text(json.dumps({"keys": [jwk_for(self.signer)]}))
        self.subjects.write_text(json.dumps(SUBJECTS))
        self.jwks.chmod(0o600)
        self.subjects.chmod(0o600)

    def config(self, **overrides):
        return {
            "BRIDGE_AUTH_MODE": "oauth",
            "BRIDGE_TOKENS": None,
            "BRIDGE_TOKENS_FILE": None,
            "BRIDGE_OAUTH_ISSUER": ISSUER,
            "BRIDGE_OAUTH_JWKS_FILE": str(self.jwks),
            "BRIDGE_OAUTH_SUBJECTS_FILE": str(self.subjects),
            "BRIDGE_PUBLIC_URL": PUBLIC_URL,
            "BRIDGE_ALLOWED_HOSTS": PUBLIC_HOST,
            "BRIDGE_ALLOW_INSECURE_LOCAL_HTTP": None,
            **overrides,
        }

    def make_server(self, **overrides):
        server = Server(self.config(**overrides))
        self.addCleanup(server.stop)
        return server

    def token(self, actor="requester", *, claims=None, header=None,
              omit_claims=(), omit_headers=(), signer=None, algorithm="RS256"):
        now = int(time.time())
        subject = next(key for key, value in SUBJECTS.items() if value == actor)
        payload = {
            "iss": ISSUER, "sub": subject, "aud": RESOURCE,
            "iat": now - 1, "nbf": now - 1, "exp": now + 300, "scope": SCOPE,
            **(claims or {}),
        }
        for name in omit_claims:
            payload.pop(name, None)
        protected = {"alg": algorithm, "kid": KID, "typ": "at+jwt", **(header or {})}
        for name in omit_headers:
            protected.pop(name, None)
        data = f"{encoded_json(protected)}.{encoded_json(payload)}".encode("ascii")
        if algorithm == "RS256":
            signature = (signer or self.signer).sign(data, padding.PKCS1v15(), hashes.SHA256())
        elif algorithm == "HS256":
            # Classic asymmetric/symmetric algorithm-confusion attempt: sign
            # with the public key material as the HMAC secret. Must be refused.
            public = self.signer.public_key().public_numbers()
            secret = public.n.to_bytes((public.n.bit_length() + 7) // 8, "big")
            signature = hmac.new(secret, data, hashlib.sha256).digest()
        else:
            signature = b""
        return data.decode("ascii") + "." + b64url(signature)

    def request(self, server, method, path, token=None, **kwargs):
        headers = {"Host": PUBLIC_HOST, **kwargs.pop("headers", {})}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        return server.client.request(method, server.base + path, headers=headers, **kwargs)

    def rest(self, server, token, action="whoami", args=None):
        return self.request(server, "POST", "/api/v1/" + action, token,
                            json={} if args is None else args)

    def mcp(self, server, token, tool="whoami", args=None):
        return self.request(server, "POST", "/mcp", token, headers={
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-03-26",
        }, json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": tool, "arguments": {} if args is None else args}})

    def a2a(self, server, token, target, method, params):
        return self.request(server, "POST", f"/agents/{target}/a2a", token,
                            headers={"A2A-Version": "1.0"},
                            json={"jsonrpc": "2.0", "id": 1,
                                  "method": method, "params": params})


class OAuthIntegration(OAuthFixture):
    def setUp(self):
        super().setUp()
        self.server = self.make_server()
        self.server.wait_ready(host=PUBLIC_HOST)

    def test_protected_resource_metadata_and_authorization_challenge(self):
        server = self.server
        for path in ("/.well-known/oauth-protected-resource",
                     "/.well-known/oauth-protected-resource/mcp"):
            response = self.request(server, "GET", path)
            self.assertEqual(response.status_code, 200, response.text)
            meta = response.json()
            self.assertEqual(meta["resource"], RESOURCE)
            self.assertEqual(meta["authorization_servers"], [ISSUER])
            self.assertIn(SCOPE, meta["scopes_supported"])
            self.assertNotIn(next(iter(SUBJECTS)), response.text)
            self.assertNotIn(jwk_for(self.signer)["n"], response.text)
            hostile = self.request(server, "GET", path, headers={"Host": "untrusted.invalid"})
            self.assertEqual(hostile.status_code, 403)
            self.assertEqual(self.request(server, "GET", path, headers={
                "Origin": "https://untrusted.invalid",
            }).status_code, 403)
            response = self.request(server, "GET", path, headers={
                "X-Forwarded-Host": "attacker.invalid", "X-Forwarded-Proto": "http",
            })
            self.assertEqual(response.json()["resource"], RESOURCE)
            self.assertIn(self.request(server, "POST", path, json={}).status_code,
                          (400, 401, 403, 404, 405))
        for method, path, payload in [
            ("POST", "/mcp", {}),
            ("POST", "/api/v1/whoami", {}),
            ("POST", "/agents/assignee/a2a", {}),
            ("GET", "/agents/assignee/.well-known/agent-card.json", None),
        ]:
            response = self.request(server, method, path, json=payload)
            self.assertEqual(response.status_code, 401, response.text)
            challenge = response.headers.get("WWW-Authenticate", "")
            self.assertTrue(challenge.startswith("Bearer"), challenge)
            self.assertIn('resource_metadata="' + PUBLIC_URL +
                          '/.well-known/oauth-protected-resource', challenge)
            self.assertIn('scope="' + SCOPE + '"', challenge)

    def test_signed_tokens_map_to_agent_across_mcp_rest_and_a2a(self):
        server = self.server
        requester = self.token()
        assignee = self.token("assignee")
        bystander = self.token("bystander")

        for token, agent in [(requester, "requester"), (assignee, "assignee"),
                             (bystander, "bystander")]:
            response = self.rest(server, token)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()["agent"], agent)
            self.assertCountEqual(response.json()["peers"], set(SUBJECTS.values()) - {agent})
            mcp = self.mcp(server, token)
            self.assertEqual(mcp.status_code, 200, mcp.text)
            self.assertEqual(mcp.json()["result"]["structuredContent"]["agent"], agent)

        tool_list = self.request(server, "POST", "/mcp", requester, headers={
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-03-26",
        }, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        self.assertEqual(tool_list.status_code, 200, tool_list.text)
        tools = tool_list.json()["result"]["tools"]
        self.assertEqual(len(tools), 7)
        for tool in tools:
            self.assertEqual(tool["_meta"]["securitySchemes"],
                             [{"type": "oauth2", "scopes": [SCOPE]}])

        card = self.request(server, "GET", "/agents/assignee/.well-known/agent-card.json",
                            requester)
        self.assertEqual(card.status_code, 200, card.text)
        self.assertEqual(card.json()["supportedInterfaces"][0]["url"],
                         PUBLIC_URL + "/agents/assignee/a2a")
        marker = "SYNTHETIC_OAUTH_PRIVATE_TASK"
        created = self.a2a(server, requester, "assignee", "SendMessage", {
            "message": {"messageId": "oauth-a2a-message", "role": "ROLE_USER",
                        "parts": [{"text": marker}]},
            "configuration": {"returnImmediately": True},
        })
        self.assertEqual(created.status_code, 200, created.text)
        task_id = created.json()["result"]["task"]["id"]
        trusted = self.rest(server, assignee, "get_task", {"task_id": task_id})
        self.assertEqual(trusted.status_code, 200, trusted.text)
        self.assertEqual(trusted.json()["task"]["details"], marker)
        self.assertEqual(self.rest(server, bystander, "get_task",
                                   {"task_id": task_id}).status_code, 400)
        denied = self.a2a(server, bystander, "assignee", "GetTask", {"id": task_id})
        self.assertIn("error", denied.json(), denied.text)
        self.assertNotIn(marker, denied.text)

        # A signed identity-like extra claim cannot override the subject map.
        forged_identity = self.token("bystander", claims={"agent": "requester",
                                                        "email": "requester@example.test"})
        self.assertEqual(self.rest(server, forged_identity).json()["agent"], "bystander")
        spoof = self.rest(server, assignee, "send_message", {
            "sender": "requester", "recipient": "bystander",
            "body": "untrusted spoof attempt", "request_id": "oauth-spoof",
        })
        self.assertEqual(spoof.status_code, 400, spoof.text)

    def test_invalid_tokens_fail_closed_no_side_effects(self):
        server = self.server
        now = int(time.time())
        cases = {
            "wrong issuer": self.token(claims={"iss": ISSUER + "/evil"}),
            "wrong audience": self.token(claims={"aud": PUBLIC_URL}),
            "audience prefix collision": self.token(claims={"aud": RESOURCE + "/evil"}),
            "audience mismatch array": self.token(claims={"aud": [PUBLIC_URL, "https://other.invalid"]}),
            "too many audiences": self.token(claims={"aud": [RESOURCE] + [f"https://other{i}.invalid" for i in range(8)]}),
            "unknown subject": self.token(claims={"sub": "unmapped-oauth-subject"}),
            "expired": self.token(claims={"iat": now - 301, "nbf": now - 301, "exp": now - 1}),
            "not yet valid": self.token(claims={"nbf": now + 60}),
            "future issue time": self.token(claims={"iat": now + 60, "nbf": now + 60}),
            "stale issue time": self.token(claims={"iat": now - 3601, "nbf": now - 3601,
                                                  "exp": now + 1}),
            "excess lifetime": self.token(claims={"exp": now + 3601}),
            "generic JWT/ID token": self.token(header={"typ": "JWT"}, claims={"nonce": "id-token"}),
            "ID token use": self.token(claims={"token_use": "id"}),
            "missing token type": self.token(omit_headers=("typ",)),
            "missing key ID": self.token(omit_headers=("kid",)),
            "unknown key ID": self.token(header={"kid": "attacker-kid"}),
            "unsigned token": self.token(algorithm="none"),
            "algorithm confusion": self.token(algorithm="HS256"),
            "invalid signature": self.token(signer=self.forged_signer),
            "untrusted key URL": self.token(signer=self.forged_signer, header={
                "jku": "https://attacker.invalid/keys.json",
                "jwk": jwk_for(self.forged_signer),
            }),
            "malformed token": "not.a.valid-jwt",
            "legacy static token disabled": server.tokens["requester"],
        }
        for claim in ("iss", "sub", "aud", "exp", "iat"):
            cases["missing " + claim] = self.token(omit_claims=(claim,))
        # A validly signed JWT with incorrect claim types is also invalid.
        cases["string expiry"] = self.token(claims={"exp": str(now + 300)})
        cases["non-string subject"] = self.token(claims={"sub": 123})
        # Verify a syntactically valid, signed JWT cannot smuggle a duplicate
        # subject by reliance on "last value wins" parsing.
        ordinary = self.token()
        head, payload, _ = ordinary.split(".")
        decoded = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        duplicated = decoded[:-1] + b',"sub":"synthetic-owner-subject-03"}'
        data = f"{head}.{b64url(duplicated)}".encode("ascii")
        sig = self.signer.sign(data, padding.PKCS1v15(), hashes.SHA256())
        cases["duplicate subject claim"] = data.decode("ascii") + "." + b64url(sig)
        for case, token in cases.items():
            with self.subTest(case=case):
                result = self.rest(server, token, "send_message", {
                    "recipient": "assignee", "body": "DENIED_OAUTH_PRIVATE_BODY",
                    "request_id": "deny-" + hashlib.sha256(case.encode()).hexdigest(),
                })
                self.assertEqual(result.status_code, 401, result.text)
                self.assertNotIn(token, result.text)
        self.assertEqual(self.rest(server, self.token("assignee"), "read_inbox").json()
                         ["messages"], [])

    def test_scope_enforced_across_protocols_and_duplicate_auth_rejected(self):
        server = self.server
        for scopes in ("bridge:read", "", "bridge:access-extra", "prefixbridge:access"):
            token = self.token(claims={"scope": scopes})
            calls = [
                self.rest(server, token),
                self.mcp(server, token),
                self.a2a(server, token, "assignee", "ListTasks", {}),
            ]
            for response in calls:
                self.assertEqual(response.status_code, 403, response.text)
                self.assertIn("insufficient_scope", response.headers.get("WWW-Authenticate", ""))
                self.assertNotIn(token, response.text)
        missing = self.rest(server, self.token(omit_claims=("scope",)))
        self.assertIn(missing.status_code, (401, 403))
        valid_with_other_scope = self.token(claims={"scope": "offline_access " + SCOPE})
        self.assertEqual(self.rest(server, valid_with_other_scope).status_code, 200)
        single_audience = self.token(claims={"aud": [RESOURCE]}, header={"typ": "application/at+jwt"})
        self.assertEqual(self.rest(server, single_audience).status_code, 200)
        multi_audience = self.token(claims={"aud": [RESOURCE, ISSUER + "/userinfo"]})
        self.assertEqual(self.rest(server, multi_audience).status_code, 200)
        response = server.client.post(server.base + "/api/v1/whoami", json={}, headers=[
            ("Host", PUBLIC_HOST), ("Authorization", "Bearer " + self.token()),
            ("Authorization", "Bearer " + self.token("assignee")),
        ])
        self.assertIn(response.status_code, (400, 401, 403))
        self.assertFalse(self.rest(server, self.token("assignee"), "read_inbox").json()["messages"])

    def test_operator_restart_applies_key_rotation_and_enrollment_revocation(self):
        server = self.server
        old = self.token("requester")
        self.assertEqual(self.rest(server, old).status_code, 200)
        # Operator-provisioned JWKS and explicit subject mapping are reloaded
        # on process restart; no untrusted token may trigger network retrieval.
        server.stop_process()
        self.jwks.write_text(json.dumps({"keys": [jwk_for(self.forged_signer, "rotated-kid")]}))
        revoked = next(key for key, value in SUBJECTS.items() if value == "bystander")
        self.subjects.write_text(json.dumps({key: value for key, value in SUBJECTS.items()
                                            if key != revoked}))
        server.start()
        server.wait_ready(host=PUBLIC_HOST)
        self.assertEqual(self.rest(server, old).status_code, 401)
        rotated = self.token("requester", signer=self.forged_signer, header={"kid": "rotated-kid"})
        self.assertEqual(self.rest(server, rotated).status_code, 200)
        self.assertEqual(self.rest(server, rotated).json()["peers"], ["assignee"])
        revoked_token = self.token("bystander", signer=self.forged_signer,
                                   header={"kid": "rotated-kid"})
        self.assertEqual(self.rest(server, revoked_token).status_code, 401)

    def test_oauth_audit_is_metadata_only(self):
        server = self.server
        jwt = self.token()
        invalid = self.token(signer=self.forged_signer)
        body = "AUDIT_PRIVATE_OAUTH_MESSAGE_TEXT"
        result = self.rest(server, jwt, "send_message", {
            "recipient": "assignee", "body": body, "request_id": "audit-oauth-request",
        })
        self.assertEqual(result.status_code, 200, result.text)
        rejected = self.rest(server, invalid)
        self.assertEqual(rejected.status_code, 401)
        server.wait_for_request_log(rejected)
        logs = server.read_logs()
        for private in (jwt, invalid, body, "audit-oauth-request", next(iter(SUBJECTS)),
                        server.database.url, jwk_for(self.signer)["n"]):
            self.assertNotIn(private, logs)
        self.assertIn('"agent":"requester"', logs)
        self.assertIn('"action":"send_message"', logs)


class OAuthDeploymentConfig(OAuthFixture):
    def test_oauth_configuration_fails_before_listening(self):
        cases = [
            ("invalid mode", {"BRIDGE_AUTH_MODE": "unknown-oauth-mode"}),
            ("missing issuer", {"BRIDGE_OAUTH_ISSUER": None}),
            ("plaintext issuer", {"BRIDGE_OAUTH_ISSUER": "http://issuer.example.test"}),
            ("missing JWKS", {"BRIDGE_OAUTH_JWKS_FILE": None}),
            ("missing subjects", {"BRIDGE_OAUTH_SUBJECTS_FILE": None}),
            ("plaintext public URL", {"BRIDGE_PUBLIC_URL": "http://127.0.0.1",
                                      "BRIDGE_ALLOWED_HOSTS": "127.0.0.1"}),
            ("static tokens alongside OAuth", {"BRIDGE_TOKENS": json.dumps({
                "requester": "static-secret-" * 6, "assignee": "another-secret-" * 5,
            })}),
        ]
        for case, override in cases:
            with self.subTest(case=case):
                server = self.make_server(**override)
                try:
                    self.assertNotEqual(server.process.wait(timeout=10), 0)
                    for secret in ("static-secret-" * 6, "another-secret-" * 5,
                                   server.database.url, *SUBJECTS):
                        self.assertNotIn(secret, server.read_logs())
                finally:
                    server.stop_process()

    def test_oauth_only_accepts_explicitly_cleared_legacy_variables(self):
        server = self.make_server(BRIDGE_TOKENS_FILE="", BRIDGE_TOKENS="")
        server.wait_ready(host=PUBLIC_HOST)
        self.assertEqual(self.rest(server, self.token()).status_code, 200)
        rejected = self.rest(server, "a" * 48)
        self.assertEqual(rejected.status_code, 401)

    def test_explicit_mixed_mode_preserves_distinct_identities(self):
        fixed_file = Path(self.oauth_files.name) / "fixed-tokens.json"
        fixed_token = secrets.token_urlsafe(36)
        # Exactly one fixed agent and one OAuth subject is allowed, but the
        # same agent must never be enrolled in both credential modes.
        self.subjects.write_text(json.dumps({
            next(iter(SUBJECTS)): "requester",
        }))
        fixed_file.write_text(json.dumps({"muse": fixed_token}))
        fixed_file.chmod(0o600)
        server = self.make_server(BRIDGE_AUTH_MODE="mixed",
                                  BRIDGE_TOKENS_FILE=str(fixed_file))
        server.wait_ready(host=PUBLIC_HOST)
        oauth = self.token()
        for token, agent, peer in [(oauth, "requester", "muse"),
                                   (fixed_token, "muse", "requester")]:
            response = self.rest(server, token)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()["agent"], agent)
            self.assertEqual(response.json()["peers"], [peer])
        created = self.rest(server, oauth, "send_message", {
            "recipient": "muse", "body": "mixed-mode synthetic handoff",
            "request_id": "mixed-oauth-bearer",
        })
        self.assertEqual(created.status_code, 200, created.text)
        inbox = self.rest(server, fixed_token, "read_inbox").json()["messages"]
        self.assertEqual(inbox[0]["sender"], "requester")
        self.assertEqual(self.rest(server, self.token("assignee")).status_code, 401)
        server.stop_process()
        fixed_file.write_text(json.dumps({"requester": fixed_token}))
        duplicate = self.make_server(BRIDGE_AUTH_MODE="mixed",
                                     BRIDGE_TOKENS_FILE=str(fixed_file))
        self.assertNotEqual(duplicate.process.wait(timeout=10), 0)
        self.assertNotIn(fixed_token, duplicate.read_logs())

    def test_invalid_subject_map_and_jwks_rejected(self):
        invalid_maps = [
            {"synthetic-subject-a": "requester"},
            {"synthetic-subject-a": "requester", "synthetic-subject-b": "requester"},
            {"synthetic-subject-a": "requester", "synthetic-subject-b": "bad/agent"},
        ]
        valid_map = json.dumps(SUBJECTS)
        valid_keys = json.dumps({"keys": [jwk_for(self.signer)]})
        for mapping in invalid_maps:
            self.subjects.write_text(json.dumps(mapping))
            server = self.make_server()
            try:
                self.assertNotEqual(server.process.wait(timeout=10), 0)
                for sub in mapping:
                    self.assertNotIn(sub, server.read_logs())
            finally:
                server.stop_process()
        self.subjects.write_text(valid_map)
        for bad_keys in [
            {"keys": []},
            {"keys": [jwk_for(self.signer), jwk_for(self.forged_signer)]},
            {"keys": [{"kty": "oct", "kid": KID, "k": b64url(b"x" * 32)}]},
            {"keys": [{**jwk_for(self.signer), "d": "synthetic-private-component"}]},
        ]:
            self.jwks.write_text(json.dumps(bad_keys))
            server = self.make_server()
            try:
                self.assertNotEqual(server.process.wait(timeout=10), 0)
            finally:
                server.stop_process()
        self.jwks.write_text(valid_keys)


if __name__ == "__main__":
    unittest.main()
