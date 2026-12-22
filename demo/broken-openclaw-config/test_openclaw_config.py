import json
import unittest
from pathlib import Path


class TestOpenClawConfigDoctor(unittest.TestCase):
    """Validates an openclaw.json against hardened self-host & capability baseline."""

    def setUp(self):
        self.cfg = json.loads((Path(__file__).resolve().parent / "openclaw.json").read_text())

    def test_web_search_enabled(self):
        also = self.cfg.get("tools", {}).get("alsoAllow", [])
        self.assertIn("web_search", also, "Missing web_search in tools.alsoAllow")
        self.assertTrue(
            self.cfg.get("tools", {}).get("web", {}).get("search", {}).get("enabled"),
            "tools.web.search.enabled must be true",
        )

    def test_ssrf_private_network_blocked(self):
        ssrf = self.cfg.get("tools", {}).get("web", {}).get("fetch", {}).get("ssrfPolicy", {})
        self.assertFalse(
            ssrf.get("dangerouslyAllowPrivateNetwork", True),
            "SSRF risk: dangerouslyAllowPrivateNetwork must be false",
        )

    def test_active_memory_matches_remember_across_conversations(self):
        if self.cfg.get("memory", {}).get("search", {}).get("rememberAcrossConversations"):
            enabled = (
                self.cfg.get("plugins", {})
                .get("entries", {})
                .get("active-memory", {})
                .get("enabled", False)
            )
            self.assertTrue(enabled, "rememberAcrossConversations=true requires plugins.entries.active-memory.enabled=true")

    def test_telemetry_disabled(self):
        self.assertFalse(self.cfg.get("telemetry", {}).get("enabled", True), "telemetry.enabled should be false")


if __name__ == "__main__":
    unittest.main()
