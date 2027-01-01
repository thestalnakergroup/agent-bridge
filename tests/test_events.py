"""Real authenticated MCP dispatch, feature flag, and validation (no outbound calls)."""
import unittest
from test_security import Server


class EventProtocol(unittest.TestCase):
    def test_disabled_and_authenticated_discovery(self):
        for enabled in ("true", "false"):
            server = Server({"BRIDGE_EVENTS_ENABLED": enabled})
            try:
                server.wait_ready()
                init = server.mcp("requester", "initialize", {
                    "protocolVersion": "2025-03-26", "capabilities": {},
                    "clientInfo": {"name": "synthetic-test", "version": "1"},
                })
                self.assertEqual(init.status_code, 200, init.text)
                self.assertEqual("events" in init.json()["result"]["capabilities"], enabled == "true")
                version = "2026-07-28"
                meta = {"io.modelcontextprotocol/protocolVersion": version,
                        "io.modelcontextprotocol/clientInfo": {"name": "synthetic-test", "version": "1"},
                        "io.modelcontextprotocol/clientCapabilities": {}}
                def modern(method):
                    return server.client.post(server.base + "/mcp", headers=server.headers(
                        "requester", **{"Accept": "application/json, text/event-stream",
                                        "MCP-Protocol-Version": version, "Mcp-Method": method}),
                        json={"jsonrpc": "2.0", "id": 2, "method": method, "params": {"_meta": meta}})
                discovery = modern("server/discover")
                self.assertEqual(discovery.status_code, 200, discovery.text)
                self.assertEqual("events" in discovery.json()["result"]["capabilities"], enabled == "true")
                self.assertEqual(server.mcp(None, "events/list", {}).status_code, 401)
                response = server.mcp("requester", "events/list", {})
                if enabled == "false":
                    self.assertEqual(response.json()["error"]["code"], -32601)
                    continue
                self.assertEqual({e["name"] for e in response.json()["result"]["events"]},
                                 {"bridge.message.received", "bridge.task.changed"})
                self.assertEqual(modern("events/list").json()["result"]["resultType"], "complete")
                invalid = server.mcp("requester", "events/subscribe", {
                    "name": "bridge.message.received", "arguments": {"sender": "assignee"},
                    "delivery": {"mode": "webhook", "url": "https://169.254.169.254/",
                                 "secret": "whsec_invalid"},
                })
                self.assertEqual(invalid.json()["error"]["code"], -32602)
                # Ordinary paths still retain their authenticated identities.
                self.assertEqual(server.mcp("assignee", "tools/call", {
                    "name": "whoami", "arguments": {},
                }).json()["result"]["structuredContent"]["agent"], "assignee")
            finally:
                server.stop()
