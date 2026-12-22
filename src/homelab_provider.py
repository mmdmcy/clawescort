#!/usr/bin/env python3
"""Read-only homelab status provider for ClawEscort.

Supports two providers with a normalized JSON-serializable schema:
- ``lmice``: queries ``lmice attention last --json``, ``lmice backups --json``,
  and ``lmice fleet list --json`` with strict privacy stripping.
- ``linux``: generic stdlib-only Linux host inspection (systemd, df, loadavg,
  docker, apt) requiring no external tools or dependencies.
"""

from __future__ import annotations

import getpass
import json
import os
import re
import shutil
import socket
import subprocess
import time
from typing import Any

LMICE_TIMEOUT_S = 10
LINUX_TIMEOUT_S = 5

_HOME_PATH_RE = re.compile(r"/(?:home|Users)/[A-Za-z0-9._-]+")
_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:\\Users\\[A-Za-z0-9._-]+")
_URL_USERINFO_RE = re.compile(r"(https?://)[^/\s@]+@", re.IGNORECASE)
_USER_AT_IP_RE = re.compile(r"[A-Za-z0-9._-]+@\d{1,3}(?:\.\d{1,3}){3}")
_PRIVATE_IP_RE = re.compile(
    r"\b(?:"
    r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|100\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}"
    r")\b"
)
_ANY_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(
    r"(?<![A-Fa-f0-9:])(?:"
    r"(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{0,4}"
    r"|::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}"
    r")(?![A-Fa-f0-9:])"
)
_TS_NET_RE = re.compile(r"\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.ts\.net\b", re.IGNORECASE)


def _env_truthy(value: str | None) -> bool:
    if not value:
        return False
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _run_cmd(cmd: list[str], timeout: int) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, "", str(exc)


def _run_json_cmd(cmd: list[str], timeout: int = LMICE_TIMEOUT_S) -> dict[str, Any] | None:
    rc, out, _ = _run_cmd(cmd, timeout=timeout)
    if rc != 0 or not out.strip():
        return None
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def _strip_privacy(text: Any) -> str:
    """Always strip SSH user@ip targets, URL userinfo, private/CGNAT IPs, and user home paths."""
    if text is None:
        return ""
    s = str(text)
    s = _HOME_PATH_RE.sub("~", s)
    s = _WIN_USER_PATH_RE.sub("~", s)
    s = _URL_USERINFO_RE.sub(r"\1[redacted-auth]@", s)
    s = _USER_AT_IP_RE.sub("~", s)
    s = _PRIVATE_IP_RE.sub("[redacted-ip]", s)
    return s


def _format_age(seconds: int | float | None) -> str:
    if seconds is None or seconds < 0:
        return "unknown"
    sec = int(seconds)
    if sec < 60:
        return f"{sec}s"
    if sec < 3600:
        return f"{sec // 60}m"
    if sec < 86400:
        return f"{sec // 3600}h"
    return f"{sec // 86400}d"


def _normalize_severity(raw: Any) -> str:
    val = str(raw or "info").strip().lower()
    if val in {"critical", "crit", "error", "err", "fatal"}:
        return "critical"
    if val in {"warn", "warning"}:
        return "warn"
    return "info"


def _categorize_alert(item_id: str, subject: str, title: str, detail: str) -> str:
    lid = item_id.lower()
    lsub = subject.lower()
    ltitle = title.lower()
    ldetail = detail.lower()
    combined = f"{lid} {ltitle} {ldetail}"

    if lid.startswith("cve:") or "cve" in lid or "cve-" in combined or "vulnerable" in combined:
        return "cve"
    if lid.startswith("actions:") or "actions-unlocked" in lid or "github actions" in combined:
        return "actions"
    if "egress" in combined or "deny list" in combined or "denylist" in combined:
        return "egress"
    if (
        "job-failed" in lid
        or "job failed" in ltitle
        or "restart-loop" in lid
        or lid.endswith(":failed")
        or lid.endswith(":unhealthy")
        or "service" in ltitle
        or "systemd" in ltitle
        or "container" in ltitle
    ):
        return "service"
    if "backup" in lid or "backup" in lsub or "backup" in ltitle:
        return "backup"
    return "other"


def _build_summary(
    devices: list[dict[str, str]],
    backups: dict[str, Any],
    alerts: list[dict[str, Any]],
    detail_override: str = "",
) -> dict[str, Any]:
    critical_count = sum(1 for a in alerts if a.get("severity") == "critical")
    warn_count = sum(1 for a in alerts if a.get("severity") == "warn")
    backup_status = str(backups.get("status") or "unknown").lower()

    if critical_count > 0 or backup_status == "critical":
        status = "critical"
    elif warn_count > 0 or backup_status == "warn":
        status = "warn"
    else:
        status = "ok"

    detail = detail_override.strip() or (
        f"{critical_count} critical, {warn_count} warn, "
        f"{len(devices)} device(s), backups {backup_status}"
    )

    return {
        "status": status,
        "detail": detail,
        "device_count": len(devices),
        "backup_status": backup_status,
        "backup_count": len(backups.get("pulls", [])),
        "critical_count": critical_count,
        "warn_count": warn_count,
        "total_alerts": len(alerts),
    }


def _collect_lmice(
    preloaded_attention: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Collect status via lmice CLI and return (normalized_payload, anon_hints)."""
    now = int(time.time())
    attention = (
        preloaded_attention
        if preloaded_attention is not None
        else _run_json_cmd(["lmice", "attention", "last", "--json"], timeout=LMICE_TIMEOUT_S)
    )
    backups_raw = _run_json_cmd(["lmice", "backups", "--json"], timeout=LMICE_TIMEOUT_S)
    fleet_raw = _run_json_cmd(["lmice", "fleet", "list", "--json"], timeout=LMICE_TIMEOUT_S)

    ok = attention is not None or backups_raw is not None or fleet_raw is not None
    generated_at = int((attention or {}).get("generated_at") or now)

    # Privacy hints harvested dynamically from raw JSON (never returned directly).
    extra_device_ids: list[str] = []
    extra_usernames: list[str] = []
    extra_backup_sources: list[str] = []
    local_device_id = str((fleet_raw or {}).get("this_device") or (attention or {}).get("device") or "")

    # Devices (strictly id + platform only; strip target, config_path, key_path, ssh).
    devices: list[dict[str, str]] = []
    seen_devices: set[str] = set()
    for dev in (fleet_raw or {}).get("devices") or []:
        if not isinstance(dev, dict):
            continue
        dev_id = str(dev.get("id") or "").strip()
        target = str(dev.get("target") or "")
        if "@" in target:
            user_part = target.split("@", 1)[0].strip()
            if user_part:
                extra_usernames.append(user_part)
        if not dev_id or dev_id in seen_devices:
            continue
        seen_devices.add(dev_id)
        devices.append(
            {
                "id": dev_id,
                "platform": "windows" if bool(dev.get("windows")) else "unix",
            }
        )

    for mach in (fleet_raw or {}).get("machines") or []:
        if not isinstance(mach, dict):
            continue
        mid = str(mach.get("id") or "").strip()
        if mid and mid not in seen_devices:
            extra_device_ids.append(mid)

    # Backups
    pulls: list[dict[str, Any]] = []
    for pull in (backups_raw or {}).get("pulls") or []:
        if not isinstance(pull, dict):
            continue
        name = _strip_privacy(pull.get("name") or "")
        source = str(pull.get("from") or "").strip()
        if source:
            extra_backup_sources.append(source)
        age_raw = pull.get("newest_age_seconds")
        try:
            age_sec = int(age_raw) if age_raw is not None else -1
        except (TypeError, ValueError):
            age_sec = -1
        try:
            copies = int(pull.get("copies") or 0)
        except (TypeError, ValueError):
            copies = 0
        pulls.append(
            {
                "name": name,
                "state": _strip_privacy(pull.get("state") or "unknown").lower(),
                "copies": copies,
                "newest_age_seconds": age_sec,
                "age_human": _format_age(age_sec),
            }
        )

    backups = {
        "status": _strip_privacy((backups_raw or {}).get("status") or "unknown").lower(),
        "detail": _strip_privacy((backups_raw or {}).get("detail") or ""),
        "pulls": pulls,
    }

    # Alerts
    alerts: list[dict[str, Any]] = []
    for item in (attention or {}).get("items") or []:
        if not isinstance(item, dict):
            continue
        item_id = _strip_privacy(item.get("id") or "")
        severity = _normalize_severity(item.get("severity"))
        subject = _strip_privacy(item.get("subject") or "")
        title = _strip_privacy(item.get("title") or "")
        detail = _strip_privacy(item.get("detail") or "")
        fix = _strip_privacy(item.get("fix") or "")
        try:
            since = int(item.get("since") or 0)
        except (TypeError, ValueError):
            since = 0
        category = _categorize_alert(item_id, subject, title, detail)
        alerts.append(
            {
                "id": item_id,
                "severity": severity,
                "category": category,
                "subject": subject,
                "title": title,
                "detail": detail,
                "fix": fix,
                "since": since,
            }
        )

    alerts = _disambiguate_alert_titles(alerts)

    summary_detail = _strip_privacy((attention or {}).get("detail") or "")
    payload = {
        "ok": ok,
        "provider": "lmice",
        "anonymized": False,
        "generated_at": generated_at,
        "summary": _build_summary(devices, backups, alerts, detail_override=summary_detail),
        "devices": devices,
        "backups": backups,
        "alerts": alerts,
    }
    hints = {
        "local_device": local_device_id,
        "extra_devices": extra_device_ids,
        "extra_usernames": extra_usernames,
        "extra_backup_sources": extra_backup_sources,
    }
    return payload, hints


def _collect_linux() -> tuple[dict[str, Any], dict[str, Any]]:
    """Collect status on any Linux host using standard system commands."""
    now = int(time.time())
    host = socket.gethostname().split(".", 1)[0] or "localhost"
    devices = [{"id": host, "platform": "unix"}]
    backups = {
        "status": "unknown",
        "detail": "No backup provider configured",
        "pulls": [],
    }
    alerts: list[dict[str, Any]] = []

    # 1. Systemd failed units (system + user)
    if shutil.which("systemctl"):
        for scope, cmd, sev in (
            ("system", ["systemctl", "--failed", "--no-legend", "--plain"], "critical"),
            ("user", ["systemctl", "--user", "--failed", "--no-legend", "--plain"], "warn"),
        ):
            rc, out, _ = _run_cmd(cmd, timeout=LINUX_TIMEOUT_S)
            if rc != 0 or not out.strip():
                continue
            for line in out.splitlines():
                parts = line.split()
                if not parts:
                    continue
                unit = parts[0]
                if unit == "●" and len(parts) > 1:
                    unit = parts[1]
                fix_cmd = (
                    f"systemctl --user status {unit}"
                    if scope == "user"
                    else f"systemctl status {unit}"
                )
                alerts.append(
                    {
                        "id": f"service:{host}:{scope}:{unit}",
                        "severity": sev,
                        "category": "service",
                        "subject": host,
                        "title": f"{host}: systemd {scope} unit {unit} failed",
                        "detail": _strip_privacy(line.strip()),
                        "fix": fix_cmd,
                        "since": now,
                    }
                )

    # 2. Root filesystem usage via df -P /
    disk_pct: int | None = None
    rc, out, _ = _run_cmd(["df", "-P", "/"], timeout=LINUX_TIMEOUT_S)
    if rc == 0:
        lines = [ln for ln in out.splitlines() if ln.strip()]
        if len(lines) >= 2:
            cols = lines[1].split()
            if len(cols) >= 5 and cols[4].endswith("%"):
                try:
                    disk_pct = int(cols[4].rstrip("%"))
                except ValueError:
                    disk_pct = None
    if disk_pct is not None and disk_pct >= 80:
        sev = "critical" if disk_pct >= 90 else "warn"
        alerts.append(
            {
                "id": f"disk:{host}:root",
                "severity": sev,
                "category": "other",
                "subject": host,
                "title": f"{host}: root filesystem at {disk_pct}%",
                "detail": f"Root partition (/) is {disk_pct}% full.",
                "fix": "Inspect large directories with du -xhd1 / and prune old logs or caches",
                "since": now,
            }
        )

    # 3. CPU load average via /proc/loadavg (fallback: uptime)
    load_1m: float | None = None
    try:
        with open("/proc/loadavg", "r", encoding="utf-8") as fh:
            load_1m = float(fh.read().split()[0])
    except (OSError, ValueError, IndexError):
        rc, out, _ = _run_cmd(["uptime"], timeout=LINUX_TIMEOUT_S)
        if rc == 0:
            m = re.search(r"load average[s]?:\s*([0-9]+(?:\.[0-9]+)?)", out)
            if m:
                load_1m = float(m.group(1))
    cpu_count = os.cpu_count() or 1
    if load_1m is not None and load_1m > max(cpu_count * 2.0, 4.0):
        alerts.append(
            {
                "id": f"load:{host}:high",
                "severity": "warn",
                "category": "other",
                "subject": host,
                "title": f"{host}: high load average ({load_1m:.2f})",
                "detail": f"1-minute load average {load_1m:.2f} exceeds 2x CPU count ({cpu_count}).",
                "fix": "Inspect top CPU/IO consumers with ps aux --sort=-%cpu | head",
                "since": now,
            }
        )

    # 4. Docker unhealthy/restarting containers (if docker exists and is accessible)
    if shutil.which("docker"):
        rc, out, _ = _run_cmd(
            ["docker", "ps", "--format", "{{.Names}}\t{{.Status}}"],
            timeout=LINUX_TIMEOUT_S,
        )
        if rc == 0 and out.strip():
            for line in out.splitlines():
                if "\t" not in line:
                    continue
                cname, cstatus = line.split("\t", 1)
                low = cstatus.lower()
                if "unhealthy" in low or "restarting" in low:
                    alerts.append(
                        {
                            "id": f"service:{host}:docker:{cname}",
                            "severity": "warn",
                            "category": "service",
                            "subject": host,
                            "title": f"{host}: docker container {cname} unhealthy",
                            "detail": _strip_privacy(f"{cname}: {cstatus}"),
                            "fix": f"docker logs --tail 50 {cname}",
                            "since": now,
                        }
                    )

    # 5. Upgradable apt packages (if apt exists)
    if shutil.which("apt"):
        rc, out, _ = _run_cmd(["apt", "list", "--upgradable"], timeout=LINUX_TIMEOUT_S)
        if rc == 0 and out.strip():
            pkg_lines = [
                ln.strip()
                for ln in out.splitlines()
                if ln.strip() and not ln.startswith("Listing") and "upgradable" in ln
            ]
            if pkg_lines:
                has_security = any("security" in ln.lower() for ln in pkg_lines)
                alerts.append(
                    {
                        "id": f"packages:{host}:upgradable",
                        "severity": "warn" if has_security else "info",
                        "category": "cve" if has_security else "other",
                        "subject": host,
                        "title": f"{host}: {len(pkg_lines)} upgradable apt package(s)",
                        "detail": _strip_privacy(", ".join(ln.split("/", 1)[0] for ln in pkg_lines[:10])),
                        "fix": "sudo apt update && sudo apt upgrade",
                        "since": now,
                    }
                )

    detail_parts = []
    if disk_pct is not None:
        detail_parts.append(f"disk {disk_pct}%")
    if load_1m is not None:
        detail_parts.append(f"load {load_1m:.2f}")
    summary = _build_summary(
        devices,
        backups,
        alerts,
        detail_override=(
            f"{sum(1 for a in alerts if a['severity'] == 'critical')} critical, "
            f"{sum(1 for a in alerts if a['severity'] == 'warn')} warn"
            + (f" ({', '.join(detail_parts)})" if detail_parts else "")
        ),
    )

    payload = {
        "ok": True,
        "provider": "linux",
        "anonymized": False,
        "generated_at": now,
        "summary": summary,
        "devices": devices,
        "backups": backups,
        "alerts": alerts,
    }
    return payload, {"local_device": host}


def _disambiguate_alert_titles(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Disambiguate duplicate alert titles with `<subject_device>: ` or deduplicate identical device-less CVE rows."""
    title_counts: dict[str, int] = {}
    for alert in alerts:
        t = str(alert.get("title") or "").strip().lower()
        if t:
            title_counts[t] = title_counts.get(t, 0) + 1

    out: list[dict[str, Any]] = []
    seen_dup_keys: set[tuple[str, str]] = set()
    for alert in alerts:
        item = dict(alert)
        title = str(item.get("title") or "").strip()
        title_low = title.lower()
        subject = str(item.get("subject") or "").strip()
        subject_device = subject.split("/", 1)[0].strip()

        if title_low and title_counts.get(title_low, 0) > 1:
            if subject_device and subject_device.lower() not in title_low:
                title = f"{subject_device}: {title}"
                item["title"] = title
            else:
                dup_key = (title.lower(), subject_device.lower())
                if dup_key in seen_dup_keys and (
                    not subject_device or item.get("category") == "cve"
                ):
                    continue
                seen_dup_keys.add(dup_key)

        out.append(item)
    return out


_PAREN_GROUP_RE = re.compile(r"\(([^()]+)\)")
_AND_MORE_RE = re.compile(r"(?:\s*(?:\.\.\.|…))?\s*\band\s+\d+\s+more\s*$", re.IGNORECASE)
_REPO_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9._-]+)?$")
_ACTIONS_NON_REPO_WORDS = {
    "all", "none", "more", "unpinned", "pinned", "locked", "unlocked",
    "action", "actions", "workflow", "workflows", "commit", "commits",
    "tag", "tags", "sha", "main", "master", "true", "false", "ok", "warn",
    "github", "repositories", "repository", "repos", "repo", "uses", "run",
}
_NON_DEVICE_SUBJECTS = {
    "extension", "extensions", "package", "packages", "service", "services",
    "backup", "backups", "actions", "repo", "repos", "repositories",
    "system", "fleet", "security", "config", "policy", "network", "egress",
    "cve", "homelab", "github", "docker", "apt", "systemd", "unknown",
}


def _extract_actions_repos(alerts: list[dict[str, Any]]) -> list[str]:
    """Extract repository names listed inside parentheses or comma-lists of GitHub Actions alerts."""
    found: set[str] = set()

    def _collect_token(raw_part: str) -> None:
        part = _AND_MORE_RE.sub("", raw_part).strip()
        part = part.strip(".… \t:;")
        if not part or part.isdigit():
            return
        if part.startswith("~/"):
            part = part.rsplit("/", 1)[-1]
        if not _REPO_TOKEN_RE.fullmatch(part):
            return
        if part.lower() in _ACTIONS_NON_REPO_WORDS:
            return
        found.add(part)

    for alert in alerts:
        if not isinstance(alert, dict):
            continue
        if str(alert.get("category") or "").strip().lower() != "actions":
            continue
        for field in ("title", "detail"):
            text = str(alert.get(field) or "")
            for m in _PAREN_GROUP_RE.finditer(text):
                for raw_part in m.group(1).split(","):
                    _collect_token(raw_part)
            if field == "detail":
                # Also catch comma/semicolon-separated repo names outside parentheses
                for raw_part in re.split(r"[,;\n]", text):
                    candidate = raw_part.strip()
                    m_lbl = re.match(r"^[A-Za-z][A-Za-z0-9 _-]{0,30}:\s+(.+)$", candidate)
                    if m_lbl:
                        candidate = m_lbl.group(1).strip()
                    first_tok = candidate.split()[0] if candidate.split() else ""
                    if " " not in candidate:
                        _collect_token(candidate)
                    elif first_tok and ("/" in first_tok or "-" in first_tok or "_" in first_tok):
                        _collect_token(first_tok)
    return sorted(found, key=str.lower)


def _compile_replacer(mapping: dict[str, str]) -> tuple[re.Pattern[str] | None, dict[str, str]]:
    clean: dict[str, str] = {}
    for k, v in mapping.items():
        key = k.strip()
        if len(key) < 2:
            continue
        clean[key.lower()] = v
    if not clean:
        return None, {}
    ordered = sorted(clean.keys(), key=len, reverse=True)
    pattern = re.compile(
        r"(?<![A-Za-z0-9])(?:" + "|".join(re.escape(k) for k in ordered) + r")(?![A-Za-z0-9])",
        re.IGNORECASE,
    )
    return pattern, clean


def _apply_anonymization(payload: dict[str, Any], hints: dict[str, Any]) -> dict[str, Any]:
    """Dynamically scrub all discovered device IDs, backup names, usernames, IPs, and .ts.net domains."""
    mapping: dict[str, str] = {}

    local_host_full = socket.gethostname().strip()
    local_host_short = local_host_full.split(".", 1)[0]
    local_device = str(hints.get("local_device") or local_host_short).strip()

    # 1. Discover device IDs (local host first -> homelab-01, then node-02, node-03, ...).
    device_ids: list[str] = []
    seen_lower: set[str] = set()

    def _add_device(name: str) -> None:
        n = name.strip()
        if not n or n.lower() in seen_lower:
            return
        seen_lower.add(n.lower())
        device_ids.append(n)

    if local_device:
        _add_device(local_device)
    if local_host_short:
        _add_device(local_host_short)
    if local_host_full and local_host_full.lower() != local_host_short.lower():
        mapping[local_host_full] = "homelab-01"

    other_devices: set[str] = set()
    for dev in payload.get("devices") or []:
        did = str(dev.get("id") or "").strip()
        if did:
            other_devices.add(did)
    for did in sorted(other_devices, key=str.lower):
        _add_device(did)

    extra_devices: set[str] = set()
    for did in hints.get("extra_devices") or []:
        if str(did).strip():
            extra_devices.add(str(did).strip())
    for did in sorted(extra_devices, key=str.lower):
        _add_device(did)

    # Also check alert subjects for any device/host prefix not yet seen when it matches
    # the first segment of a known device or stands alone without spaces/slashes.
    for alert in payload.get("alerts") or []:
        subj = str(alert.get("subject") or "").strip()
        head = subj.split("/", 1)[0].strip()
        if head and " " not in head and head.lower() not in seen_lower and head.lower() not in _NON_DEVICE_SUBJECTS:
            # Only treat as a host if it also appears as the second colon field of id
            aid_parts = str(alert.get("id") or "").split(":")
            if len(aid_parts) >= 2 and aid_parts[1].split("/", 1)[0].lower() == head.lower():
                _add_device(head)

    for idx, did in enumerate(device_ids):
        alias = "homelab-01" if idx == 0 else f"node-{idx + 1:02d}"
        mapping[did] = alias

    # 2. Discover backup pull names and backup sources.
    pulls = (payload.get("backups") or {}).get("pulls") or []
    pull_names = sorted({str(p.get("name") or "").strip() for p in pulls if p.get("name")}, key=str.lower)
    for idx, pname in enumerate(pull_names, start=1):
        mapping[pname] = f"backup-set-{idx:02d}"

    backup_sources = sorted(
        {str(s).strip() for s in (hints.get("extra_backup_sources") or []) if str(s).strip()},
        key=str.lower,
    )
    for idx, src in enumerate(backup_sources, start=1):
        if src.lower() not in {k.lower() for k in mapping}:
            mapping[src] = f"backup-source-{idx:02d}"

    # Also scrub non-generic leading tokens of hyphenated backup names/sources
    # (e.g. "<project>-encrypted" or "<project>-backup" -> "<project>" -> "project-01")
    # so standalone project references in alerts are anonymized too.
    generic_tokens = {
        "backup", "backups", "data", "daily", "weekly", "monthly", "encrypted",
        "secrets", "secret", "config", "state", "local", "remote", "server",
        "client", "host", "node", "homelab", "system", "linux", "windows",
        "docker", "archive", "files", "home", "root", "user", "test", "prod",
        "staging", "main", "openclaw", "lmice",
    }
    project_tokens: set[str] = set()
    for raw_name in list(pull_names) + list(backup_sources):
        parts = [p for p in re.split(r"[-_]", raw_name) if p]
        if len(parts) >= 2:
            for part in parts:
                if len(part) >= 4 and part.lower() not in generic_tokens:
                    project_tokens.add(part)
    existing_lower = {k.lower() for k in mapping}
    for idx, tok in enumerate(sorted(project_tokens, key=str.lower), start=1):
        if tok.lower() not in existing_lower:
            mapping[tok] = f"project-{idx:02d}"
            existing_lower.add(tok.lower())

    # 3. Discover repository names listed inside parentheses of GitHub Actions alerts -> repo-01, repo-02, ...
    existing_lower = {k.lower() for k in mapping}
    actions_repos = _extract_actions_repos(payload.get("alerts") or [])
    repo_idx = 1
    for repo in actions_repos:
        if repo.lower() not in existing_lower:
            alias = f"repo-{repo_idx:02d}"
            mapping[repo] = alias
            existing_lower.add(repo.lower())
            repo_idx += 1
    for repo in actions_repos:
        if "/" in repo:
            alias = mapping.get(repo) or f"repo-{repo_idx:02d}"
            for seg in repo.split("/"):
                s = seg.strip()
                if len(s) >= 4 and s.lower() not in _ACTIONS_NON_REPO_WORDS and s.lower() not in existing_lower and not s.isdigit():
                    mapping[s] = alias
                    existing_lower.add(s.lower())

    # 3b. Discover app/service slugs in alert subjects like "<device>/<app-slug>" (e.g. sign-in:<dev>/<app>)
    app_idx = 1
    for alert in payload.get("alerts") or []:
        subj = str(alert.get("subject") or "").strip()
        if "/" not in subj:
            continue
        parts = [p.strip() for p in subj.split("/") if p.strip()]
        for seg in parts[1:]:
            low_seg = seg.lower()
            if len(seg) < 3 or low_seg in _NON_DEVICE_SUBJECTS or low_seg in _ACTIONS_NON_REPO_WORDS or low_seg in existing_lower:
                continue
            alias = f"app-{app_idx:02d}"
            mapping[seg] = alias
            existing_lower.add(low_seg)
            spaced = seg.replace("-", " ").replace("_", " ").strip()
            if spaced.lower() != low_seg and spaced.lower() not in existing_lower:
                mapping[spaced] = alias
                existing_lower.add(spaced.lower())
            app_idx += 1

    # 4. Discover local and fleet usernames -> operator.
    usernames: set[str] = set()
    try:
        local_user = getpass.getuser().strip()
        if local_user:
            usernames.add(local_user)
    except Exception:
        pass
    for u in hints.get("extra_usernames") or []:
        if str(u).strip():
            usernames.add(str(u).strip())
    for u in sorted(usernames, key=str.lower):
        if u.lower() not in {k.lower() for k in mapping}:
            mapping[u] = "operator"

    pattern, lookup = _compile_replacer(mapping)

    def _scrub(text: Any) -> str:
        s = _strip_privacy(text)
        s = _TS_NET_RE.sub("[redacted-tailnet]", s)
        s = _ANY_IPV4_RE.sub("[redacted-ip]", s)
        s = _IPV6_RE.sub("[redacted-ip]", s)
        if pattern is not None:
            s = pattern.sub(lambda m: lookup[m.group(0).lower()], s)
        return s

    anon_devices = [
        {"id": _scrub(d.get("id")), "platform": str(d.get("platform") or "unix")}
        for d in (payload.get("devices") or [])
    ]
    anon_pulls = [
        {
            "name": _scrub(p.get("name")),
            "state": _scrub(p.get("state")),
            "copies": int(p.get("copies") or 0),
            "newest_age_seconds": int(p.get("newest_age_seconds") or 0),
            "age_human": str(p.get("age_human") or "unknown"),
        }
        for p in pulls
    ]
    anon_backups = {
        "status": _scrub((payload.get("backups") or {}).get("status")),
        "detail": _scrub((payload.get("backups") or {}).get("detail")),
        "pulls": anon_pulls,
    }
    anon_alerts = [
        {
            "id": _scrub(a.get("id")),
            "severity": str(a.get("severity") or "info"),
            "category": str(a.get("category") or "other"),
            "subject": _scrub(a.get("subject")),
            "title": _scrub(a.get("title")),
            "detail": _scrub(a.get("detail")),
            "fix": _scrub(a.get("fix")),
            "since": int(a.get("since") or 0),
        }
        for a in (payload.get("alerts") or [])
    ]

    anon_summary = dict(payload.get("summary") or {})
    anon_summary["detail"] = _scrub(anon_summary.get("detail"))

    return {
        "ok": bool(payload.get("ok")),
        "provider": str(payload.get("provider") or "linux"),
        "anonymized": True,
        "generated_at": int(payload.get("generated_at") or int(time.time())),
        "summary": anon_summary,
        "devices": anon_devices,
        "backups": anon_backups,
        "alerts": anon_alerts,
    }


def get_homelab_status(provider: str = "auto", anonymize: bool = False) -> dict[str, Any]:
    """Return normalized homelab health status from ``lmice`` or generic ``linux``."""
    requested = (provider or "auto").strip().lower()
    if requested == "auto":
        env_provider = os.environ.get("CLAWESCORT_PROVIDER", "auto").strip().lower()
        if env_provider in {"auto", "lmice", "linux"}:
            requested = env_provider

    if requested not in {"auto", "lmice", "linux"}:
        raise ValueError(f"Unsupported provider: {provider!r} (expected 'auto', 'lmice', or 'linux')")

    effective_anonymize = bool(anonymize) or _env_truthy(os.environ.get("CLAWESCORT_ANONYMIZE"))

    preloaded_attention: dict[str, Any] | None = None
    selected = requested
    if selected == "auto":
        if shutil.which("lmice"):
            preloaded_attention = _run_json_cmd(
                ["lmice", "attention", "last", "--json"],
                timeout=LMICE_TIMEOUT_S,
            )
            selected = "lmice" if preloaded_attention is not None else "linux"
        else:
            selected = "linux"

    if selected == "lmice":
        payload, hints = _collect_lmice(preloaded_attention=preloaded_attention)
    else:
        payload, hints = _collect_linux()

    if effective_anonymize:
        return _apply_anonymization(payload, hints)
    return payload


if __name__ == "__main__":
    print(json.dumps(get_homelab_status(), indent=2))
