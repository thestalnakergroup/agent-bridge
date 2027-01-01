"""Fail closed on invalid email route configuration; never contact AWS or email."""
import json
import unittest
from test_security import Server


class EmailWakeConfiguration(unittest.TestCase):
    def test_missing_or_invalid_config_never_listens_or_logs_address(self):
        marker = "PRIVATE_SYNTHETIC_ADDRESS@example.net"
        configs = [
            None,
            json.dumps({"from": "bridge@example.com", "region": "us-east-1",
                        "routes": [{"sender": "requester", "recipient": "unregistered",
                                    "address": marker}]}),
            json.dumps({"from": "bridge@example.com", "region": "us-east-1",
                        "routes": [{"sender": "requester", "recipient": "assignee",
                                    "address": marker + "\nBcc: other@example.net"}]}),
        ]
        for config in configs:
            server = Server({"BRIDGE_EMAIL_WAKE_ENABLED": "true",
                             "BRIDGE_EMAIL_WAKE_CONFIG": config})
            try:
                self.assertNotEqual(server.process.wait(timeout=10), 0)
                self.assertNotIn(marker, server.read_logs())
            finally:
                server.stop()
