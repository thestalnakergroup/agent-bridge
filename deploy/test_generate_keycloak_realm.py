import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from generate_keycloak_realm import ROLE, SCOPE, realm_config


class RealmConfigTest(unittest.TestCase):
    def test_restricts_clients_and_keeps_users_unenrolled(self):
        resource = "https://bridge.example.invalid/mcp"
        config = realm_config("bridge-test", "https://bridge.example.invalid", [
            ("host-a", "https://host-a.example.invalid/callback", False),
            ("host-b", "https://host-b.example.invalid/callback", True),
        ])
        self.assertFalse(config["registrationAllowed"])
        self.assertEqual(config["users"], [])
        self.assertEqual(config["scopeMappings"], [{"clientScope": SCOPE, "roles": [ROLE]}])
        self.assertEqual(config["clients"][0]["clientId"], resource)
        self.assertEqual(config["clients"][0]["attributes"]["resource_url"], resource)
        self.assertFalse(config["clients"][0]["standardFlowEnabled"])
        self.assertEqual(config["clientScopes"][0]["protocolMappers"][0]["config"]["included.client.audience"], resource)
        for client in config["clients"][1:]:
            self.assertTrue(client["standardFlowEnabled"])
            self.assertFalse(client["implicitFlowEnabled"])
            self.assertFalse(client["directAccessGrantsEnabled"])
            self.assertFalse(client["serviceAccountsEnabled"])
            self.assertFalse(client["fullScopeAllowed"])
            self.assertEqual(client["defaultClientScopes"], [SCOPE])
            self.assertEqual(client["attributes"]["pkce.code.challenge.method"], "S256")
            self.assertEqual(client["attributes"]["access.token.header.type.rfc9068"], "true")
            self.assertNotIn("secret", client)
        self.assertFalse(config["clients"][1]["publicClient"])
        self.assertTrue(config["clients"][2]["publicClient"])

    def test_rejects_unsafe_inputs(self):
        origin = "https://bridge.example.invalid"
        for redirect in ["http://example.invalid/callback", "https://*.example.invalid/callback", "https://example.invalid/*", "https://user@example.invalid/callback", "https://example.invalid/callback#fragment", "https://example.invalid/callback?query=true", "https://example.invalid/callback?", "https://example.invalid/%2A", "https://example.invalid/callback#"]:
            with self.subTest(redirect=redirect), self.assertRaises(ValueError):
                realm_config("bridge", origin, [("a", redirect, False)])
        with self.assertRaises(ValueError):
            realm_config("master", origin, [("a", "https://example.invalid/callback", False)])
        with self.assertRaises(ValueError):
            realm_config("bridge", origin + "/mcp", [("a", "https://example.invalid/callback", False)])
        with self.assertRaises(ValueError):
            realm_config("bridge", origin, [("a", "https://example.invalid/callback", False)] * 2)

    def test_cli_writes_exclusively(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "realm.json"
            cmd = [sys.executable, str(Path(__file__).with_name("generate_keycloak_realm.py")), "--realm", "bridge-test", "--bridge-origin", "https://bridge.example.invalid", "--confidential-client", "host-a=https://host-a.example.invalid/callback", "--output", str(dest)]
            subprocess.run(cmd, check=True, capture_output=True)
            original = dest.read_bytes()
            self.assertEqual(json.loads(original)["realm"], "bridge-test")
            self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
            self.assertEqual(dest.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
