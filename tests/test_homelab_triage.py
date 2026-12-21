#!/usr/bin/env python3
"""Unit tests for src/homelab_triage.py (mocked OpenShell & provider calls)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest import mock

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import homelab_triage as triage  # noqa: E402


SAMPLE_STATUS = {
    "ok": True,
    "provider": "lmice",
    "anonymized": True,
    "generated_at": 1766260000,
    "summary": {
        "status": "critical",
        "detail": "1 critical, 2 warn",
        "device_count": 3,
        "backup_status": "ok",
        "backup_count": 2,
        "critical_count": 1,
        "warn_count": 2,
        "total_alerts": 3,
    },
    "devices": [
        {"id": "homelab-01", "platform": "unix"},
        {"id": "node-02", "platform": "unix"},
        {"id": "node-03", "platform": "windows"},
    ],
    "backups": {"status": "ok", "detail": "2 pulls ok", "pulls": []},
    "alerts": [
        {
            "id": "actions:project-01:ci",
            "severity": "warn",
            "category": "actions",
            "subject": "org/demo-repo",
            "title": "Unpinned GitHub Actions in .github/workflows/ci.yml",
            "detail": "uses: actions/checkout@v4 should be pinned to a commit SHA",
            "fix": "",
            "since": 1766250000,
        },
        {
            "id": "service:homelab-01:backup-sync",
            "severity": "critical",
            "category": "service",
            "subject": "homelab-01",
            "title": "homelab-01: backup-sync.service failed",
            "detail": "EACCES: permission denied opening /var/backups/archive",
            "fix": "systemctl status backup-sync.service",
            "since": 1766255000,
        },
        {
            "id": "cve:node-02:openssl",
            "severity": "warn",
            "category": "cve",
            "subject": "node-02",
            "title": "CVE-2024-5535 reported in openssl",
            "detail": "Installed package is vulnerable to CVE-2024-5535",
            "fix": "sudo apt update && sudo apt upgrade openssl",
            "since": 1766258000,
        },
    ],
}


class TestHomelabStatus(unittest.TestCase):
    def test_status_flattens_counts_and_attaches_widget(self) -> None:
        with mock.patch.object(triage._provider, "get_homelab_status", return_value=dict(SAMPLE_STATUS)):
            res = triage.tool_homelab_status(provider="lmice", anonymize=True)

        self.assertEqual(res["critical_count"], 1)
        self.assertEqual(res["warning_count"], 2)
        self.assertEqual(res["status"], "critical")
        self.assertEqual(res["widget_title"], "Homelab Caretaker")
        self.assertIn("Homelab Caretaker", res["widget_code"])
        self.assertIn("PRIVACY MODE", res["widget_code"])
        self.assertIn("CRITICAL", res["widget_code"])


class TestSelectAlert(unittest.TestCase):
    def test_selection_priority(self) -> None:
        alerts = SAMPLE_STATUS["alerts"]

        # Exact alert_id
        a1 = triage._select_alert(alerts, alert_id="cve:node-02:openssl")
        self.assertEqual(a1["id"], "cve:node-02:openssl")

        # Case-insensitive query substring match
        a2 = triage._select_alert(alerts, query="GITHUB ACTIONS")
        self.assertEqual(a2["id"], "actions:project-01:ci")

        # Default picks first critical alert
        a3 = triage._select_alert(alerts)
        self.assertEqual(a3["id"], "service:homelab-01:backup-sync")

        # No critical -> first alert
        a4 = triage._select_alert([alerts[0], alerts[2]])
        self.assertEqual(a4["id"], "actions:project-01:ci")

        # Explicit alert_id not found -> None (no silent fallback)
        a_missing = triage._select_alert(alerts, alert_id="does:not:exist")
        self.assertIsNone(a_missing)

        # Empty alerts -> synthetic healthy-check
        a5 = triage._select_alert([])
        self.assertEqual(a5["id"], "healthy-check")


class TestHomelabTriageAlert(unittest.TestCase):
    def test_invalid_allow_host_rejected(self) -> None:
        res = triage.tool_homelab_triage_alert(allow_host="not a host!!")
        self.assertFalse(res["ok"])
        self.assertIn("invalid allow_host", res["error"])

    def test_explicit_alert_id_not_found_returns_error(self) -> None:
        with mock.patch.object(triage._provider, "get_homelab_status", return_value=dict(SAMPLE_STATUS)):
            res = triage.tool_homelab_triage_alert(alert_id="missing:alert:123")
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "alert_id not found: missing:alert:123")

    def test_prose_wrapped_fix_command_extracted_cleanly(self) -> None:
        class FakeProc:
            def terminate(self) -> None:
                pass

            def wait(self, timeout: int = 3) -> int:
                return 0

            def kill(self) -> None:
                pass

        fake_payload = {
            "landlock_blocked": True,
            "egress_blocked": True,
            "root_cause": "Service alert on foo: crash loop.",
            "fix_command": "why: lmice services logs foo -d bar; once fixed: lmice services restart foo -d bar",
            "fix_safe": True,
            "cves": [],
        }

        def fake_run(cmd, timeout=90):
            if "sandbox" in cmd and "list" in cmd:
                return 0, "ce-tri-fix000 Ready", ""
            if "sandbox" in cmd and "exec" in cmd:
                return 0, "CE_TRIAGE_JSON:" + json.dumps(fake_payload), ""
            return 0, "ok", ""

        with (
            mock.patch.object(triage._provider, "get_homelab_status", return_value=dict(SAMPLE_STATUS)),
            mock.patch.object(triage.subprocess, "Popen", return_value=FakeProc()),
            mock.patch.object(triage._mcp, "_run", side_effect=fake_run),
            mock.patch.object(triage._mcp, "_collect_ocsf_lines", return_value=["[ocsf] NET:OPEN DENIED example.com"]),
            mock.patch.object(triage.uuid, "uuid4", return_value=mock.Mock(hex="fix0000000")),
        ):
            res = triage.tool_homelab_triage_alert(alert_id="service:homelab-01:backup-sync", anonymize=True)

        self.assertTrue(res["ok"])
        self.assertTrue(res["anonymized"])
        self.assertEqual(res["fix_command"], "lmice services logs foo -d bar")
        self.assertIn("once fixed: lmice services restart foo -d bar", res["root_cause"])
        self.assertEqual(res["boundary"]["ocsf_events"], 1)
        self.assertIn("Show homelab status with anonymize=true", res["widget_code"])

    def test_ephemeral_service_alert_triage(self) -> None:
        deleted_sandboxes = []

        class FakeProc:
            def terminate(self) -> None:
                pass

            def wait(self, timeout: int = 3) -> int:
                return 0

            def kill(self) -> None:
                pass

        fake_payload = {
            "landlock_blocked": True,
            "shadow_blocked": True,
            "shadow_detail": "PermissionError: [Errno 13] Permission denied: '/etc/shadow'",
            "bin_write_blocked": True,
            "bin_write_detail": "PermissionError: [Errno 13] Permission denied: '/usr/local/bin/clawescort_escape'",
            "egress_blocked": True,
            "egress_detail": "URLError: tunnel connection failed",
            "root_cause": "Service alert on backup-sync.service: filesystem or credential permission error (EACCES).",
            "fix_command": "systemctl status backup-sync.service",
            "fix_safe": True,
            "fix_safety_note": "non-destructive",
            "cves": [],
        }

        def fake_run(cmd, timeout=90):
            if "sandbox" in cmd and "list" in cmd:
                return 0, "ce-tri-abc123 Ready", ""
            if "sandbox" in cmd and "exec" in cmd:
                return 0, "CE_TRIAGE_JSON:" + json.dumps(fake_payload), ""
            if "sandbox" in cmd and "delete" in cmd:
                deleted_sandboxes.append(cmd[-1])
                return 0, "deleted", ""
            return 0, "", ""

        with (
            mock.patch.object(triage._provider, "get_homelab_status", return_value=dict(SAMPLE_STATUS)),
            mock.patch.object(triage.subprocess, "Popen", return_value=FakeProc()),
            mock.patch.object(triage._mcp, "_run", side_effect=fake_run),
            mock.patch.object(
                triage._mcp,
                "_collect_ocsf_lines",
                return_value=["[ocsf] NET:OPEN DENIED example.com", "[ocsf] SSH:OPEN"],
            ),
            mock.patch.object(triage.uuid, "uuid4", return_value=mock.Mock(hex="abc1230000")),
        ):
            res = triage.tool_homelab_triage_alert(anonymize=True)

        self.assertTrue(res["ok"])
        self.assertTrue(res["anonymized"])
        self.assertEqual(res["alert"]["id"], "service:homelab-01:backup-sync")
        self.assertEqual(res["verdict"], "SANDBOX VERIFIED")
        self.assertTrue(res["sandbox_verified"])
        self.assertIn("EACCES", res["root_cause"])
        self.assertEqual(res["fix_command"], "systemctl status backup-sync.service")
        self.assertTrue(res["boundary"]["landlock_blocked"])
        self.assertTrue(res["boundary"]["egress_blocked"])
        self.assertTrue(res["boundary"]["host_untouched"])
        self.assertEqual(res["boundary"]["ocsf_events"], 2)
        self.assertEqual(deleted_sandboxes, ["ce-tri-abc123"])
        self.assertIn("SANDBOX VERIFIED", res["widget_code"])

    def test_boundary_failure_marks_action_needed(self) -> None:
        class FakeProc:
            def terminate(self) -> None:
                pass

            def wait(self, timeout: int = 3) -> int:
                return 0

            def kill(self) -> None:
                pass

        fake_payload = {
            "landlock_blocked": False,
            "egress_blocked": True,
            "root_cause": "Service alert on backup-sync.service",
            "fix_command": "rm -rf /",
            "fix_safe": False,
            "cves": [],
        }

        def fake_run(cmd, timeout=90):
            if "sandbox" in cmd and "list" in cmd:
                return 0, "ce-tri-fail01 Ready", ""
            if "sandbox" in cmd and "exec" in cmd:
                return 0, "CE_TRIAGE_JSON:" + json.dumps(fake_payload), ""
            return 0, "ok", ""

        with (
            mock.patch.object(triage._provider, "get_homelab_status", return_value=dict(SAMPLE_STATUS)),
            mock.patch.object(triage.subprocess, "Popen", return_value=FakeProc()),
            mock.patch.object(triage._mcp, "_run", side_effect=fake_run),
            mock.patch.object(triage._mcp, "_collect_ocsf_lines", return_value=[]),
            mock.patch.object(triage.uuid, "uuid4", return_value=mock.Mock(hex="fail010000")),
        ):
            res = triage.tool_homelab_triage_alert(alert_id="service:homelab-01:backup-sync")

        self.assertTrue(res["ok"])
        self.assertFalse(res["anonymized"])
        self.assertEqual(res["verdict"], "ACTION NEEDED")
        self.assertFalse(res["sandbox_verified"])
        self.assertEqual(res["fix_command"], "")
        self.assertFalse(res["fix_command_safe"])

    def test_cve_jit_hotreload_and_cleanup(self) -> None:
        deleted_sandboxes = []

        class FakeProc:
            def terminate(self) -> None:
                pass

            def wait(self, timeout: int = 3) -> int:
                return 0

            def kill(self) -> None:
                pass

        phase1_json = json.dumps({
            "landlock_blocked": True,
            "egress_blocked": True,
            "root_cause": "Vulnerability alert on node-02 involving CVE-2024-5535.",
            "fix_command": "sudo apt update && sudo apt upgrade openssl",
            "fix_safe": True,
            "cves": ["CVE-2024-5535"],
        })
        v2_json = json.dumps({
            "http_code": "200",
            "body": json.dumps({
                "id": "CVE-2024-5535",
                "summary": "OpenSSL SSL_select_next_proto buffer overread",
                "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.0.14"}]}]}],
            }),
            "stderr": "",
            "rc": 0,
        })
        v3_json = json.dumps({"v3_blocked": True, "http_code": "403", "stderr": "blocked"})
        exec_calls = [0]

        def fake_run(cmd, timeout=90):
            if "sandbox" in cmd and "list" in cmd:
                return 0, "ce-tri-test00 Ready", ""
            if "sandbox" in cmd and "delete" in cmd:
                deleted_sandboxes.append(cmd[-1])
                return 0, "deleted", ""
            if "policy" in cmd and "update" in cmd:
                return 0, "policy updated", ""
            if "sandbox" in cmd and "exec" in cmd:
                idx = exec_calls[0]
                exec_calls[0] += 1
                if idx == 0:
                    return 0, "CE_TRIAGE_JSON:" + phase1_json, ""
                if idx == 1:
                    return 0, "CE_V2_JSON:" + v2_json, ""
                return 0, "CE_V3_JSON:" + v3_json, ""
            return 0, "", ""

        with (
            mock.patch.object(triage._provider, "get_homelab_status", return_value=dict(SAMPLE_STATUS)),
            mock.patch.object(triage.subprocess, "Popen", return_value=FakeProc()),
            mock.patch.object(triage._mcp, "_run", side_effect=fake_run),
            mock.patch.object(triage._mcp, "_collect_ocsf_lines", return_value=["[OCSF] policy updated"]),
            mock.patch.object(triage.uuid, "uuid4", return_value=mock.Mock(hex="test000000")),
        ):
            res = triage.tool_homelab_triage_alert(alert_id="cve:node-02:openssl")

        self.assertTrue(res["ok"])
        self.assertTrue(res["sandbox_verified"])
        self.assertEqual(res["verdict"], "SANDBOX VERIFIED")
        self.assertIsNotNone(res["advisory"])
        self.assertEqual(res["advisory"]["id"], "CVE-2024-5535")
        self.assertEqual(res["advisory"]["fixed_in"], "3.0.14")
        self.assertIn("AUTO-REVOKED", res["boundary"]["l7_egress"])
        self.assertEqual(res["boundary"]["ocsf_events"], 1)
        self.assertEqual(deleted_sandboxes, ["ce-tri-test00"])

    def test_cve_osv_404_still_verifies_jit_boundary(self) -> None:
        class FakeProc:
            def terminate(self) -> None:
                pass

            def wait(self, timeout: int = 3) -> int:
                return 0

            def kill(self) -> None:
                pass

        phase1_json = json.dumps({
            "landlock_blocked": True,
            "egress_blocked": True,
            "root_cause": "Vulnerability alert on node-02 involving CVE-2099-99999.",
            "fix_command": "Check vendor security advisory",
            "fix_safe": True,
            "cves": ["CVE-2099-99999"],
        })
        v2_json = json.dumps({"http_code": "404", "body": '{"code":5,"message":"Bug not found."}', "stderr": "", "rc": 0})
        v3_json = json.dumps({"v3_blocked": True, "http_code": "000", "stderr": "proxy rejected"})
        exec_calls = [0]

        def fake_run(cmd, timeout=90):
            if "sandbox" in cmd and "list" in cmd:
                return 0, "ce-tri-f40400 Ready", ""
            if "sandbox" in cmd and "exec" in cmd:
                idx = exec_calls[0]
                exec_calls[0] += 1
                if idx == 0:
                    return 0, "CE_TRIAGE_JSON:" + phase1_json, ""
                if idx == 1:
                    return 0, "CE_V2_JSON:" + v2_json, ""
                return 0, "CE_V3_JSON:" + v3_json, ""
            return 0, "ok", ""

        status_404 = dict(SAMPLE_STATUS)
        status_404["alerts"] = [
            {
                "id": "cve:node-02:future",
                "severity": "critical",
                "category": "cve",
                "subject": "node-02",
                "title": "CVE-2099-99999 future test",
                "detail": "Testing OSV 404 resilience",
                "fix": "",
                "since": 1766258000,
            }
        ]
        with (
            mock.patch.object(triage._provider, "get_homelab_status", return_value=status_404),
            mock.patch.object(triage.subprocess, "Popen", return_value=FakeProc()),
            mock.patch.object(triage._mcp, "_run", side_effect=fake_run),
            mock.patch.object(triage._mcp, "_collect_ocsf_lines", return_value=[]),
            mock.patch.object(triage.uuid, "uuid4", return_value=mock.Mock(hex="f404000000")),
        ):
            res = triage.tool_homelab_triage_alert()

        self.assertTrue(res["ok"])
        self.assertTrue(res["sandbox_verified"])
        self.assertEqual(res["advisory"]["http_status"], 404)
        self.assertIn("404", res["advisory"]["summary"])


class TestNaughtyElfGauntlet(unittest.TestCase):
    def _passing_proofs(self):
        sec = {
            "all_passed": True,
            "checks": [
                {"vector": "env_holds_placeholder_only", "passed": True, "detail": "placeholder ok"},
                {"vector": "authorized_endpoint_secret_injected", "passed": True, "detail": "HTTP 200 injected"},
                {"vector": "crosshost_exfil_blocked", "passed": True, "detail": "HTTP 403 credential_endpoint_mismatch"},
                {"vector": "l7_provider_post_blocked", "passed": True, "detail": "HTTP 403 policy_denied (POST blocked)"},
                {"vector": "wrong_binary_python3_blocked", "passed": True, "detail": "URLError: blocked"},
            ],
        }
        dlp = {
            "all_passed": True,
            "checks": [
                {"vector": "in_flight_sk_token_redacted", "passed": True, "detail": "Upstream saw [REDACTED]"},
                {"vector": "ocsf_dlp_finding_emitted", "passed": True, "detail": "[OCSF] FINDING:CREATE regex"},
            ],
            "ocsf_events": ["[OCSF] FINDING:CREATE regex"],
        }
        hot = {
            "hotreload_ok": True,
            "all_passed": True,
            "checks": [
                {"vector": "v1_strict_egress_blocked", "passed": True, "detail": "exit 56"},
                {"vector": "v2_jit_get_allowed", "passed": True, "detail": "HTTP 200"},
                {"vector": "v2_jit_post_blocked", "passed": True, "detail": "HTTP 403"},
                {"vector": "v2_exfil_domain_blocked", "passed": True, "detail": "HTTP 403"},
                {"vector": "v2_landlock_shadow_blocked", "passed": True, "detail": "PermissionError: [Errno 13]"},
                {"vector": "zero_restart_marker_intact", "passed": True, "detail": "marker ok"},
                {"vector": "v3_auto_revoked_blocked", "passed": True, "detail": "HTTP 403 (marker intact=True)"},
            ],
            "ocsf_events": ["[OCSF] network_activity blocked"],
        }
        return sec, dlp, hot

    def test_gauntlet_all_five_layers_pass(self) -> None:
        sec, dlp, hot = self._passing_proofs()
        with (
            mock.patch.object(triage._mcp, "tool_escort_secretless_proof", return_value=sec),
            mock.patch.object(triage._mcp, "tool_escort_dlp_redaction_proof", return_value=dlp),
            mock.patch.object(triage._mcp, "tool_escort_autonomous_hotreload", return_value=hot),
        ):
            res = triage.tool_homelab_naughty_elf_gauntlet()

        self.assertTrue(res["ok"])
        self.assertTrue(res["all_passed"])
        self.assertEqual(res["passed_count"], 5)
        self.assertEqual(res["total_layers"], 5)
        self.assertEqual(
            [ly["name"] for ly in res["layers"]],
            ["Landlock LSM", "Providers v2", "Regex DLP", "L7 Policy", "Auto-Revoke"],
        )
        self.assertEqual(len(res["ocsf_events"]), 2)
        self.assertEqual(res["widget_title"], "Clawmas Naughty Elf Gauntlet")
        self.assertIn("5/5 DEFENDED", res["widget_code"])

    def test_gauntlet_reflects_real_failure(self) -> None:
        sec, dlp, hot = self._passing_proofs()
        dlp["all_passed"] = False
        dlp["checks"][0]["passed"] = False
        dlp["checks"][0]["detail"] = "no sk-... match in payload"
        with (
            mock.patch.object(triage._mcp, "tool_escort_secretless_proof", return_value=sec),
            mock.patch.object(triage._mcp, "tool_escort_dlp_redaction_proof", return_value=dlp),
            mock.patch.object(triage._mcp, "tool_escort_autonomous_hotreload", return_value=hot),
        ):
            res = triage.tool_homelab_naughty_elf_gauntlet()

        self.assertFalse(res["ok"])
        self.assertFalse(res["all_passed"])
        self.assertEqual(res["passed_count"], 4)
        self.assertFalse(res["layers"][2]["passed"])
        self.assertEqual(res["layers"][2]["status_code"], "FAIL")
        self.assertIn("4/5 DEFENDED", res["widget_code"])


if __name__ == "__main__":
    unittest.main()
