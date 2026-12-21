#!/usr/bin/env python3
"""Unit and live tests for homelab_provider."""

from __future__ import annotations

import json
import os
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import homelab_provider as hp  # noqa: E402


MOCK_ATTENTION = {
    "schema_version": "linuxmice.attention.last.v1",
    "device": "alpha-box",
    "generated_at": 1790000000,
    "status": "critical",
    "detail": "1 critical, 4 warnings for jdoe@100.64.10.1 in /home/jdoe/work",
    "items": [
        {
            "id": "health:alpha-box:lmice-job-failed",
            "severity": "critical",
            "subject": "alpha-box",
            "title": "alpha-box: lmice job failed",
            "detail": "Backup source /home/jdoe/data/db.sqlite unreadable on 100.64.10.1 (alpha-box.tail1234.ts.net)",
            "fix": "ssh jdoe@192.168.1.50 and inspect /home/jdoe/logs",
            "since": 1789999000,
        },
        {
            "id": "cve:beta-win:packages",
            "severity": "warn",
            "subject": "beta-win",
            "title": "beta-win: 2 vulnerable packages (CVE-2026-0001)",
            "detail": "openssl vulnerable on 10.0.0.42",
            "fix": "upgrade packages on beta-win",
            "since": 1789998000,
        },
        {
            "id": "actions:alpha-box/repos:actions-unlocked",
            "severity": "warn",
            "subject": "alpha-box/repos",
            "title": "alpha-box: GitHub Actions not locked to a commit",
            "detail": "/home/jdoe/repos/acme-app uses @v4",
            "fix": "gh actions-lock",
            "since": 1789997000,
        },
        {
            "id": "privacy:gamma-node:egress-denied",
            "severity": "warn",
            "subject": "gamma-node",
            "title": "gamma-node: egress hit deny list",
            "detail": "Blocked connection from 100.64.10.9 to gamma-node.tail1234.ts.net",
            "fix": "check egress rules",
            "since": 1789996000,
        },
        {
            "id": "backup:acme-encrypted:stale",
            "severity": "warn",
            "subject": "acme-encrypted",
            "title": "Backup acme-encrypted is stale",
            "detail": "Pull from acme-backup has not updated for user jdoe",
            "fix": "lmice backups pull acme-encrypted",
            "since": 1789995000,
        },
        {
            "id": "hygiene:alpha-box:reboot-pending",
            "severity": "info",
            "subject": "alpha-box",
            "title": "alpha-box: reboot pending",
            "detail": "Kernel update installed; minimal impact expected.",
            "fix": "reboot alpha-box",
            "since": 1789994000,
        },
    ],
}

MOCK_BACKUPS = {
    "schema_version": "linuxmice.backups.v1",
    "device": "alpha-box",
    "status": "ok",
    "detail": "2 pull(s) stored in /home/jdoe/Backups",
    "pulls": [
        {
            "name": "acme-encrypted",
            "from": "acme-backup",
            "to": "/home/jdoe/Backups/acme",
            "state": "ok",
            "copies": 7,
            "newest_age_seconds": 7200,
        },
        {
            "name": "orion-secrets",
            "from": "orion-backup",
            "to": "/home/jdoe/Backups/orion",
            "state": "warn",
            "copies": 3,
            "newest_age_seconds": 172800,
        },
    ],
}

MOCK_FLEET = {
    "schema_version": 1,
    "config_path": "/home/jdoe/.config/linuxmice/fleet.toml",
    "key_path": "/home/jdoe/.local/state/linuxmice/fleet/id_ed25519",
    "this_device": "alpha-box",
    "devices": [
        {"id": "beta-win", "target": "winuser@100.64.10.2", "windows": True},
        {"id": "alpha-box", "target": "jdoe@100.64.10.1"},
        {"id": "gamma-node", "target": "svcuser@192.168.1.99"},
    ],
    "machines": [
        {"id": "beta-win", "kind": "device", "windows": True},
        {"id": "alpha-box", "kind": "device", "windows": False},
        {"id": "gamma-node", "kind": "device", "windows": False},
        {"id": "edge-vps", "kind": "server", "windows": False},
    ],
}


def _mock_lmice_json(cmd: list[str], timeout: int = 10):
    if cmd[:3] == ["lmice", "attention", "last"]:
        return MOCK_ATTENTION
    if cmd[:2] == ["lmice", "backups"]:
        return MOCK_BACKUPS
    if cmd[:3] == ["lmice", "fleet", "list"]:
        return MOCK_FLEET
    return None


class TestLmiceAdapter(unittest.TestCase):
    @mock.patch.object(hp, "_run_json_cmd", side_effect=_mock_lmice_json)
    def test_lmice_parsing_and_privacy_stripping(self, _mock_run):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CLAWESCORT_ANONYMIZE", None)
            os.environ.pop("CLAWESCORT_PROVIDER", None)
            res = hp.get_homelab_status(provider="lmice", anonymize=False)

        self.assertTrue(res["ok"])
        self.assertEqual(res["provider"], "lmice")
        self.assertFalse(res["anonymized"])
        self.assertEqual(res["generated_at"], 1790000000)

        # Summary checks
        summary = res["summary"]
        self.assertEqual(summary["status"], "critical")
        self.assertEqual(summary["device_count"], 3)
        self.assertEqual(summary["backup_status"], "ok")
        self.assertEqual(summary["backup_count"], 2)
        self.assertEqual(summary["critical_count"], 1)
        self.assertEqual(summary["warn_count"], 4)
        self.assertEqual(summary["total_alerts"], 6)

        # Devices: platform mapping and strict key stripping
        self.assertEqual(
            res["devices"],
            [
                {"id": "beta-win", "platform": "windows"},
                {"id": "alpha-box", "platform": "unix"},
                {"id": "gamma-node", "platform": "unix"},
            ],
        )

        # Backups parsing + age_human
        pulls = res["backups"]["pulls"]
        self.assertEqual(pulls[0]["name"], "acme-encrypted")
        self.assertEqual(pulls[0]["age_human"], "2h")
        self.assertEqual(pulls[1]["age_human"], "2d")

        # Categories
        cats = {a["id"]: a["category"] for a in res["alerts"]}
        self.assertEqual(cats["health:alpha-box:lmice-job-failed"], "service")
        self.assertEqual(cats["cve:beta-win:packages"], "cve")
        self.assertEqual(cats["actions:alpha-box/repos:actions-unlocked"], "actions")
        self.assertEqual(cats["privacy:gamma-node:egress-denied"], "egress")
        self.assertEqual(cats["backup:acme-encrypted:stale"], "backup")
        self.assertEqual(cats["hygiene:alpha-box:reboot-pending"], "other")

        # Strict privacy stripping even with anonymize=False
        blob = json.dumps(res)
        self.assertNotIn("config_path", blob)
        self.assertNotIn("key_path", blob)
        self.assertNotIn("target", blob)
        self.assertNotIn("/home/jdoe", blob)
        self.assertNotIn("jdoe@100.64.10.1", blob)
        self.assertNotIn("jdoe@192.168.1.50", blob)
        self.assertNotIn("100.64.10.1", blob)
        self.assertNotIn("192.168.1.50", blob)
        self.assertNotIn("10.0.0.42", blob)
        self.assertIn("~/data/db.sqlite", blob)
        self.assertIn("~/Backups", blob)

    @mock.patch.object(hp, "_run_json_cmd", side_effect=_mock_lmice_json)
    @mock.patch("homelab_provider.getpass.getuser", return_value="jdoe")
    @mock.patch("homelab_provider.socket.gethostname", return_value="alpha-box.local")
    def test_anonymize_mode_scrubs_all_identifiers(self, _mock_host, _mock_user, _mock_run):
        res = hp.get_homelab_status(provider="lmice", anonymize=True)
        self.assertTrue(res["anonymized"])

        blob = json.dumps(res)
        for forbidden in (
            "alpha-box",
            "beta-win",
            "gamma-node",
            "edge-vps",
            "acme-encrypted",
            "orion-secrets",
            "acme-backup",
            "orion-backup",
            "jdoe",
            "winuser",
            "svcuser",
            ".ts.net",
            "100.64.10.1",
            "192.168.1.50",
            "10.0.0.42",
        ):
            self.assertNotIn(forbidden.lower(), blob.lower(), f"Leaked identifier: {forbidden}")

        # Verify no IPv4 remains anywhere
        self.assertEqual(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", blob), [])

        # Verify deterministic aliases: local host -> homelab-01, others -> node-02..
        dev_ids = {d["id"] for d in res["devices"]}
        self.assertIn("homelab-01", dev_ids)
        self.assertIn("node-02", dev_ids)
        self.assertIn("node-03", dev_ids)

        pull_names = {p["name"] for p in res["backups"]["pulls"]}
        self.assertEqual(pull_names, {"backup-set-01", "backup-set-02"})

        # Word-boundary safety: "minimal" should remain intact
        self.assertIn("minimal impact expected", blob)

    @mock.patch("homelab_provider.getpass.getuser", return_value="jdoe")
    @mock.patch("homelab_provider.socket.gethostname", return_value="alpha-box.local")
    def test_anonymize_scrubs_actions_parenthesized_repos(self, _mock_host, _mock_user):
        att = {
            "device": "alpha-box",
            "generated_at": 1790000000,
            "status": "warn",
            "detail": "2 actions warnings",
            "items": [
                {
                    "id": "actions:alpha-box:unlocked-1",
                    "severity": "warn",
                    "subject": "alpha-box",
                    "title": "alpha-box: GitHub Actions not locked (agent-workspace-linux, katteby)",
                    "detail": "Workflows in (agent-workspace-linux, katteby) use mutable tags",
                    "fix": "gh actions-lock",
                    "since": 1789997000,
                },
                {
                    "id": "actions:alpha-box:unlocked-2",
                    "severity": "warn",
                    "subject": "alpha-box",
                    "title": "alpha-box: GitHub Actions unlocked (drills-2026-11-20-newcomer/linuxmice, secret-infra and 4 more)",
                    "detail": "Pin actions in (drills-2026-11-20-newcomer/linuxmice, ... and 4 more)",
                    "fix": "gh actions-lock",
                    "since": 1789997001,
                },
            ],
        }

        def fake_json(cmd, timeout=10):
            if cmd[:3] == ["lmice", "attention", "last"]:
                return att
            if cmd[:2] == ["lmice", "backups"]:
                return MOCK_BACKUPS
            if cmd[:3] == ["lmice", "fleet", "list"]:
                return MOCK_FLEET
            return None

        with mock.patch.object(hp, "_run_json_cmd", side_effect=fake_json):
            res = hp.get_homelab_status(provider="lmice", anonymize=True)

        blob = json.dumps(res)
        for leaked in (
            "agent-workspace-linux",
            "katteby",
            "drills-2026-11-20-newcomer",
            "linuxmice",
            "secret-infra",
        ):
            self.assertNotIn(leaked.lower(), blob.lower(), f"Leaked repo name: {leaked}")
        self.assertIn("repo-01", blob)
        self.assertIn("repo-02", blob)
        self.assertIn("repo-03", blob)
        self.assertIn("repo-04", blob)

    @mock.patch("homelab_provider.getpass.getuser", return_value="jdoe")
    @mock.patch("homelab_provider.socket.gethostname", return_value="alpha-box.local")
    def test_duplicate_cve_titles_disambiguated_and_deviceless_deduped(self, _mock_host, _mock_user):
        att = {
            "device": "alpha-box",
            "generated_at": 1790000000,
            "status": "warn",
            "detail": "duplicate CVEs",
            "items": [
                {
                    "id": "cve:alpha-box:104007",
                    "severity": "warn",
                    "subject": "alpha-box",
                    "title": "CVE-2026-104007: kernel privilege escalation",
                    "detail": "Affected kernel on alpha-box",
                    "fix": "sudo apt upgrade",
                    "since": 1789998000,
                },
                {
                    "id": "cve:beta-win:104007",
                    "severity": "warn",
                    "subject": "beta-win",
                    "title": "CVE-2026-104007: kernel privilege escalation",
                    "detail": "Affected kernel on beta-win",
                    "fix": "upgrade windows",
                    "since": 1789998001,
                },
                {
                    "id": "cve:global:99999:a",
                    "severity": "warn",
                    "subject": "",
                    "title": "CVE-2026-99999: shared advisory",
                    "detail": "Duplicate deviceless CVE 1",
                    "fix": "patch",
                    "since": 1789998002,
                },
                {
                    "id": "cve:global:99999:b",
                    "severity": "warn",
                    "subject": "",
                    "title": "CVE-2026-99999: shared advisory",
                    "detail": "Duplicate deviceless CVE 2",
                    "fix": "patch",
                    "since": 1789998003,
                },
            ],
        }

        def fake_json(cmd, timeout=10):
            if cmd[:3] == ["lmice", "attention", "last"]:
                return att
            if cmd[:2] == ["lmice", "backups"]:
                return MOCK_BACKUPS
            if cmd[:3] == ["lmice", "fleet", "list"]:
                return MOCK_FLEET
            return None

        with mock.patch.object(hp, "_run_json_cmd", side_effect=fake_json):
            res_raw = hp.get_homelab_status(provider="lmice", anonymize=False)
            res_anon = hp.get_homelab_status(provider="lmice", anonymize=True)

        titles_raw = [a["title"] for a in res_raw["alerts"]]
        self.assertEqual(
            titles_raw,
            [
                "alpha-box: CVE-2026-104007: kernel privilege escalation",
                "beta-win: CVE-2026-104007: kernel privilege escalation",
                "CVE-2026-99999: shared advisory",
            ],
        )
        self.assertEqual(res_raw["summary"]["total_alerts"], 3)

        titles_anon = [a["title"] for a in res_anon["alerts"]]
        self.assertEqual(
            titles_anon,
            [
                "homelab-01: CVE-2026-104007: kernel privilege escalation",
                "node-02: CVE-2026-104007: kernel privilege escalation",
                "CVE-2026-99999: shared advisory",
            ],
        )


class TestProviderSelectionAndEnv(unittest.TestCase):
    @mock.patch("homelab_provider.shutil.which", return_value=None)
    def test_auto_falls_back_to_linux_without_lmice(self, _mock_which):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CLAWESCORT_PROVIDER", None)
            os.environ.pop("CLAWESCORT_ANONYMIZE", None)
            res = hp.get_homelab_status(provider="auto")
        self.assertEqual(res["provider"], "linux")
        self.assertTrue(res["ok"])

    @mock.patch.object(hp, "_run_json_cmd", side_effect=_mock_lmice_json)
    @mock.patch("homelab_provider.shutil.which", return_value="/usr/local/bin/lmice")
    def test_auto_uses_lmice_when_available(self, _mock_which, _mock_run):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CLAWESCORT_PROVIDER", None)
            os.environ.pop("CLAWESCORT_ANONYMIZE", None)
            res = hp.get_homelab_status(provider="auto")
        self.assertEqual(res["provider"], "lmice")
        self.assertTrue(res["ok"])

    def test_env_defaults_respected(self):
        with mock.patch.dict(
            os.environ,
            {"CLAWESCORT_PROVIDER": "linux", "CLAWESCORT_ANONYMIZE": "true"},
            clear=False,
        ):
            res = hp.get_homelab_status()
        self.assertEqual(res["provider"], "linux")
        self.assertTrue(res["anonymized"])

    def test_invalid_provider_raises(self):
        with self.assertRaises(ValueError):
            hp.get_homelab_status(provider="nonexistent")


class TestLinuxAdapter(unittest.TestCase):
    def test_linux_adapter_live(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CLAWESCORT_PROVIDER", None)
            os.environ.pop("CLAWESCORT_ANONYMIZE", None)
            res = hp.get_homelab_status(provider="linux", anonymize=False)

        self.assertTrue(res["ok"])
        self.assertEqual(res["provider"], "linux")
        self.assertFalse(res["anonymized"])
        self.assertIsInstance(res["generated_at"], int)
        self.assertEqual(len(res["devices"]), 1)
        self.assertEqual(res["devices"][0]["platform"], "unix")
        self.assertIn(res["summary"]["status"], {"ok", "warn", "critical"})
        for alert in res["alerts"]:
            for key in ("id", "severity", "category", "subject", "title", "detail", "fix", "since"):
                self.assertIn(key, alert)

    def test_linux_adapter_mocked_alerts(self):
        def fake_cmd(cmd: list[str], timeout: int = 5):
            if cmd[:2] == ["systemctl", "--failed"]:
                return 0, "nginx.service loaded failed failed A high performance web server\n", ""
            if cmd[:3] == ["systemctl", "--user", "--failed"]:
                return 0, "", ""
            if cmd[:2] == ["df", "-P"]:
                return 0, "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 100 92 8 92% /\n", ""
            if cmd[:2] == ["docker", "ps"]:
                return 0, "api-worker\tUp 2 hours (unhealthy)\n", ""
            if cmd[:2] == ["apt", "list"]:
                return 0, "Listing...\nopenssl/noble-security 3.0.13 amd64 [upgradable from: 3.0.12]\n", ""
            return 1, "", ""

        with (
            mock.patch.object(hp, "_run_cmd", side_effect=fake_cmd),
            mock.patch("homelab_provider.shutil.which", return_value="/usr/bin/tool"),
            mock.patch("homelab_provider.socket.gethostname", return_value="labhost"),
            mock.patch("homelab_provider.os.cpu_count", return_value=2),
            mock.patch("builtins.open", mock.mock_open(read_data="9.50 8.10 7.00 3/400 1234\n")),
        ):
            res = hp.get_homelab_status(provider="linux", anonymize=False)

        self.assertEqual(res["summary"]["status"], "critical")
        ids = {a["id"] for a in res["alerts"]}
        self.assertIn("service:labhost:system:nginx.service", ids)
        self.assertIn("disk:labhost:root", ids)
        self.assertIn("load:labhost:high", ids)
        self.assertIn("service:labhost:docker:api-worker", ids)
        self.assertIn("packages:labhost:upgradable", ids)
        pkg_alert = next(a for a in res["alerts"] if a["id"] == "packages:labhost:upgradable")
        self.assertEqual(pkg_alert["category"], "cve")
        self.assertEqual(pkg_alert["severity"], "warn")


if __name__ == "__main__":
    unittest.main()
