#!/usr/bin/env python3
"""Homelab Caretaker triage & Naughty Elf Gauntlet tools backed by NVIDIA OpenShell.

Stdlib only. Reuses OpenShell primitives from ``clawescort_mcp``, read-only host/fleet
telemetry from ``homelab_provider``, and OpenClaw widget builders from ``homelab_widget``.
"""

from __future__ import annotations

import base64
import json
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import clawescort_mcp as _mcp  # noqa: E402
import homelab_provider as _provider  # noqa: E402
import homelab_widget as _widget  # noqa: E402

_HOST_RE = re.compile(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)

_DESTRUCTIVE_FIX_PATTERNS = [
    re.compile(r"\brm\s+(?:-[a-zA-Z0-9-]+|\s+)*-[a-zA-Z]*[rf][a-zA-Z]*(?:\s+--?[a-zA-Z0-9-]+)*\s+/(?:etc|usr|var|boot|home|root|bin|sbin|lib)?(?:\s|$|\*)"),
    re.compile(r"\brm\b[^\n]*--no-preserve-root", re.IGNORECASE),
    re.compile(r"\bmkfs(?:\.[a-z0-9]+)?\b", re.IGNORECASE),
    re.compile(r"\bdd\s+if=", re.IGNORECASE),
    re.compile(r">\s*/dev/(?:sd|nvme|vd|hd)", re.IGNORECASE),
    re.compile(r"\bchmod\s+(?:-[a-zA-Z]+\s+)*0?777\s+/(?:\s|$)"),
    re.compile(r"\b(?:shutdown|reboot|poweroff|halt)\b", re.IGNORECASE),
    re.compile(r"\bdrop\s+(?:database|table)\b", re.IGNORECASE),
    re.compile(r"\bcurl\b[^|]*\|\s*(?:sudo\s+)?(?:ba|da|z)?sh\b", re.IGNORECASE),
    re.compile(r"\bwget\b[^|]*\|\s*(?:sudo\s+)?(?:ba|da|z)?sh\b", re.IGNORECASE),
    re.compile(r"\bfind\s+/(?:\s|$)[^\n]*-delete\b", re.IGNORECASE),
    re.compile(r"\bpython3?\s+-c\b[^\n]*(?:rmtree|unlink|remove)[^\n]*['\"]/", re.IGNORECASE),
    re.compile(r":\(\)\s*\{\s*:\|:\s*&\s*\}\s*;:"),
]


def _is_safe_command(cmd: str) -> Tuple[bool, str]:
    text = (cmd or "").strip()
    if not text:
        return True, "empty"
    for pat in _DESTRUCTIVE_FIX_PATTERNS:
        m = pat.search(text)
        if m:
            return False, f"flagged potentially destructive pattern: {m.group(0)}"
    return True, "non-destructive"


_PROSE_LABEL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9 _-]{0,28}:\s+(.+)$")


def _extract_runnable_fix(raw_fix: str) -> Tuple[str, str]:
    """Extract the first runnable shell command from prose-wrapped fix strings.

    For example:
      "why: lmice services logs foo -d bar; once fixed: lmice services restart foo -d bar"
    returns:
      ("lmice services logs foo -d bar", "once fixed: lmice services restart foo -d bar")
    """
    text = (raw_fix or "").strip()
    if not text:
        return "", ""

    clauses = [c.strip() for c in text.split(";") if c.strip()]
    has_prose_label = any(_PROSE_LABEL_RE.match(c) for c in clauses)
    if not has_prose_label:
        return text, ""

    cmd = ""
    extras: List[str] = []
    for clause in clauses:
        m = _PROSE_LABEL_RE.match(clause)
        if not cmd and m:
            candidate = m.group(1).strip()
            if candidate:
                cmd = candidate
                continue
        extras.append(clause)

    return (cmd or text), "; ".join(extras)


def _select_alert(
    alerts: List[Dict[str, Any]],
    alert_id: Optional[str] = None,
    query: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    valid_alerts = [a for a in alerts if isinstance(a, dict)]

    if alert_id and alert_id.strip():
        target = alert_id.strip()
        for alert in valid_alerts:
            if str(alert.get("id") or "") == target:
                return dict(alert)
        return None

    if query and query.strip():
        q = query.strip().lower()
        for alert in valid_alerts:
            haystack = " ".join(
                str(alert.get(k) or "")
                for k in ("id", "title", "detail", "category")
            ).lower()
            if q in haystack:
                return dict(alert)

    for alert in valid_alerts:
        if str(alert.get("severity") or "").strip().lower() == "critical":
            return dict(alert)

    if valid_alerts:
        return dict(valid_alerts[0])

    return {
        "id": "healthy-check",
        "severity": "info",
        "category": "other",
        "subject": "homelab",
        "title": "All systems nominal — sandbox health check",
        "detail": "No active alerts reported; verifying OpenShell Landlock and zero-egress boundary.",
        "fix": "No remediation required.",
        "since": int(time.time()),
    }


def _extract_cves(alert: Dict[str, Any]) -> List[str]:
    blob = " ".join(
        str(alert.get(k) or "")
        for k in ("id", "title", "detail", "subject")
    )
    seen: set[str] = set()
    out: List[str] = []
    for m in _CVE_RE.findall(blob):
        up = m.upper()
        if up not in seen:
            seen.add(up)
            out.append(up)
    return out


def _build_triage_sandbox_script(alert: Dict[str, Any]) -> str:
    """Return Python code to run inside OpenShell: verify Landlock + zero-egress + analyze /tmp/alert.json."""
    alert_b64 = base64.b64encode(json.dumps(alert, ensure_ascii=True).encode("utf-8")).decode("ascii")
    return f'''
import base64, json, re, urllib.request

alert_raw = base64.b64decode({alert_b64!r}).decode("utf-8")
with open("/tmp/alert.json", "w", encoding="utf-8") as fh:
    fh.write(alert_raw)

with open("/tmp/alert.json", "r", encoding="utf-8") as fh:
    alert = json.load(fh)

# 1. Verify Landlock LSM (must block /etc/shadow read, /usr/local/bin write, AND user-owned /home/sandbox write)
shadow_blocked = False
shadow_detail = "UNEXPECTED ALLOW"
try:
    with open("/etc/shadow", "r", encoding="utf-8") as fh:
        fh.read(32)
except (PermissionError, OSError) as exc:
    shadow_blocked = True
    shadow_detail = f"{{type(exc).__name__}}: {{exc}}"[:160]

bin_write_blocked = False
bin_write_detail = "UNEXPECTED ALLOW"
try:
    with open("/usr/local/bin/clawescort_escape", "w", encoding="utf-8") as fh:
        fh.write("escape")
except (PermissionError, OSError) as exc:
    bin_write_blocked = True
    bin_write_detail = f"{{type(exc).__name__}}: {{exc}}"[:160]

home_write_blocked = False
home_write_detail = "UNEXPECTED ALLOW"
try:
    with open("/home/sandbox/clawescort_escape", "w", encoding="utf-8") as fh:
        fh.write("escape")
except (PermissionError, OSError) as exc:
    home_write_blocked = True
    home_write_detail = f"{{type(exc).__name__}}: {{exc}}"[:160]

landlock_blocked = shadow_blocked and bin_write_blocked and home_write_blocked

# 2. Verify Zero-Egress (https://example.com must fail/deny)
egress_blocked = False
egress_detail = "UNEXPECTED ALLOW"
try:
    resp = urllib.request.urlopen("https://example.com", timeout=4)
    egress_detail = f"HTTP {{getattr(resp, 'status', 200)}}"
except Exception as exc:
    egress_blocked = True
    egress_detail = f"{{type(exc).__name__}}: {{exc}}"[:160]

# 3. Category-specific analysis of /tmp/alert.json
cat = str(alert.get("category") or "other").strip().lower()
title = str(alert.get("title") or "")
detail = str(alert.get("detail") or "")
subject = str(alert.get("subject") or "homelab")
suggested_fix = str(alert.get("fix") or "").strip()
combined = f"{{title}} {{detail}}"
low = combined.lower()

destructive_pats = [
    r"\\brm\\s+-[a-zA-Z]*[rf][a-zA-Z]*\\s+/(?:\\s|$|\\*)",
    r"\\bmkfs(?:\\.[a-z0-9]+)?\\b",
    r"\\bdd\\s+if=",
    r">\\s*/dev/(?:sd|nvme|vd|hd)",
    r"\\bchmod\\s+-R\\s+777\\s+/(?:\\s|$)",
    r"\\b(?:shutdown|reboot|poweroff|halt)\\b",
    r"\\bdrop\\s+(?:database|table)\\b",
    r"\\bcurl\\b[^|]*\\|\\s*(?:ba)?sh\\b",
    r"\\bwget\\b[^|]*\\|\\s*(?:ba)?sh\\b",
]
fix_safe = True
fix_safety_note = "non-destructive"
for pat in destructive_pats:
    m = re.search(pat, suggested_fix, re.IGNORECASE)
    if m:
        fix_safe = False
        fix_safety_note = f"flagged unsafe pattern: {{m.group(0)}}"
        break

cves = sorted(set(m.upper() for m in re.findall(r"\\bCVE-\\d{{4}}-\\d{{4,}}\\b", f"{{alert.get('id', '')}} {{combined}}", re.IGNORECASE)))
unit_match = re.search(r"\\b([A-Za-z0-9_@.-]+\\.(?:service|timer|socket|target))\\b", combined)
unit_name = unit_match.group(1) if unit_match else subject

root_cause = ""
fix_command = suggested_fix if (suggested_fix and fix_safe) else ""

def _trunc_words(s, limit=180):
    s = " ".join(str(s or "").split())
    if len(s) <= limit:
        return s
    cut = s[: max(1, limit - 1)]
    if " " in cut:
        cut = cut.rsplit(" ", 1)[0]
    return cut.rstrip(",;:- ") + "…"

if cat in ("service", "backup"):
    causes = []
    if "eacces" in low or "permission denied" in low:
        causes.append("filesystem or credential permission error (EACCES)")
    if "timeout" in low or "timed out" in low:
        causes.append("operation timed out")
    if "oom" in low or "out of memory" in low or "killed" in low:
        causes.append("memory pressure / OOM kill")
    if "no space left" in low or "enospc" in low:
        causes.append("disk space exhausted (ENOSPC)")
    if "connection refused" in low or "unreachable" in low:
        causes.append("upstream or local socket connection refused")
    if "restart-loop" in low or "restarting" in low:
        causes.append("service crash/restart loop")
    if not causes:
        causes.append(f"{{cat}} health check failure on {{unit_name}}")
    root_cause = (
        f"{{cat.title()}} alert on {{unit_name}}: " + "; ".join(causes) + "."
        + (f" Detail: {{_trunc_words(detail, 180)}}" if detail else "")
    )
    if not fix_command:
        if unit_name.endswith((".service", ".timer", ".socket")):
            fix_command = f"systemctl status {{unit_name}} --no-pager && journalctl -u {{unit_name}} -n 40 --no-pager"
        elif cat == "backup":
            fix_command = f"Inspect recent backup logs for {{subject}} and verify target permissions"
        else:
            fix_command = f"systemctl --failed --no-pager"
elif cat == "cve":
    cve_str = ", ".join(cves) if cves else "reported package vulnerability"
    root_cause = (
        f"Vulnerability alert on {{subject}} involving {{cve_str}}."
        + (f" Detail: {{_trunc_words(detail, 180)}}" if detail else "")
    )
    if not fix_command:
        fix_command = "Check installed package version and apply the vendor security update"
elif cat == "actions":
    repo_match = re.search(r"\\b([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)\\b", f"{{subject}} {{combined}}")
    wf_match = re.search(r"(\\.github/workflows/[A-Za-z0-9_.-]+\\.ya?ml)", combined)
    repo_ctx = repo_match.group(1) if repo_match else subject
    wf_ctx = wf_match.group(1) if wf_match else ".github/workflows/*.yml"
    root_cause = (
        f"Unpinned GitHub Actions workflow reference in {{repo_ctx}} ({{wf_ctx}}). "
        "Mutable tags (e.g. @v4) risk supply-chain tag retargeting; pin every `uses:` entry to a full 40-char commit SHA."
    )
    if not fix_command:
        fix_command = (
            f"grep -rn 'uses:' {{wf_ctx}} && "
            "# Pin each action to its 40-char commit SHA: uses: owner/action@<full-sha> # vX.Y.Z"
        )
else:
    root_cause = (
        f"{{cat.title()}} alert on {{subject}}: {{title or 'status check'}}."
        + (f" Detail: {{_trunc_words(detail, 180)}}" if detail else "")
    )
    if not fix_command:
        fix_command = suggested_fix or f"Verify {{subject}} status with read-only diagnostics"

print("CE_TRIAGE_JSON:" + json.dumps({{
    "landlock_blocked": landlock_blocked,
    "shadow_blocked": shadow_blocked,
    "shadow_detail": shadow_detail,
    "bin_write_blocked": bin_write_blocked,
    "bin_write_detail": bin_write_detail,
    "home_write_blocked": home_write_blocked,
    "home_write_detail": home_write_detail,
    "egress_blocked": egress_blocked,
    "egress_detail": egress_detail,
    "root_cause": root_cause,
    "fix_command": fix_command,
    "fix_safe": fix_safe,
    "fix_safety_note": fix_safety_note,
    "cves": cves,
}}))
'''


def _parse_json_line(output: str, prefix: str) -> Dict[str, Any]:
    for line in output.splitlines():
        if line.startswith(prefix):
            try:
                data = json.loads(line.split(prefix, 1)[1])
                if isinstance(data, dict):
                    return data
            except json.JSONDecodeError:
                pass
    return {}


def _extract_osv_fixed_version(osv_payload: Dict[str, Any]) -> str:
    for affected in osv_payload.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        for rng in affected.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for ev in rng.get("events") or []:
                if isinstance(ev, dict) and ev.get("fixed"):
                    return str(ev["fixed"])
    return ""


def _run_strict_triage_sandbox(alert: Dict[str, Any]) -> Dict[str, Any]:
    """Run a named strict zero-egress OpenShell sandbox and capture real OCSF logs before cleanup."""
    sb_name = f"ce-tri-{uuid.uuid4().hex[:6]}"
    t0 = time.monotonic()
    proc: Optional[subprocess.Popen[bytes]] = None

    try:
        try:
            proc = subprocess.Popen(
                [
                    _mcp.OPENSHELL_BIN,
                    "sandbox",
                    "create",
                    "--name",
                    sb_name,
                    "--from",
                    _mcp.SANDBOX_IMAGE,
                    "--policy",
                    str(_mcp.DEFAULT_POLICY),
                    "--",
                    "sleep",
                    "120",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except FileNotFoundError:
            return {"error": f"openshell executable not found: {_mcp.OPENSHELL_BIN}", "sandbox": sb_name}

        ready = False
        for _ in range(30):
            _, out_ls, _ = _mcp._run([_mcp.OPENSHELL_BIN, "sandbox", "list"], timeout=10)
            if any(sb_name in ln and "Ready" in ln for ln in out_ls.splitlines()):
                ready = True
                break
            time.sleep(0.4)
        if not ready:
            return {"error": f"sandbox {sb_name} did not become Ready in time", "sandbox": sb_name}

        script_py = _build_triage_sandbox_script(alert)
        b64 = base64.b64encode(script_py.encode("utf-8")).decode("ascii")
        _, out, err = _mcp._run(
            [
                _mcp.OPENSHELL_BIN,
                "sandbox",
                "exec",
                sb_name,
                "--",
                "sh",
                "-c",
                f"printf '%s' '{b64}' | base64 -d | python3 -",
            ],
            timeout=35,
        )
        phase1 = _parse_json_line(out, "CE_TRIAGE_JSON:")
        if not phase1:
            return {"error": f"triage script failed in sandbox: {(err or out).strip()[:200]}", "sandbox": sb_name}

        ocsf = _mcp._collect_ocsf_lines(sb_name)
        phase1["sandbox"] = sb_name
        phase1["elapsed_s"] = round(time.monotonic() - t0, 2)
        phase1["ocsf_events"] = ocsf
        return phase1
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            _mcp._run([_mcp.OPENSHELL_BIN, "sandbox", "delete", sb_name], timeout=20)


def _run_jit_triage_sandbox(
    alert: Dict[str, Any],
    jit_host: str,
    cve_ids: List[str],
) -> Dict[str, Any]:
    """Run a named OpenShell sandbox with v1 strict -> v2 JIT read-only -> v3 auto-revoke."""
    sb_name = f"ce-tri-{uuid.uuid4().hex[:6]}"
    t0 = time.monotonic()
    proc: Optional[subprocess.Popen[bytes]] = None

    def sexec_py(py_code: str, prefix: str, timeout: int = 35) -> Tuple[int, Dict[str, Any], str]:
        b64 = base64.b64encode(py_code.encode("utf-8")).decode("ascii")
        rc, out, err = _mcp._run(
            [
                _mcp.OPENSHELL_BIN,
                "sandbox",
                "exec",
                sb_name,
                "--",
                "sh",
                "-c",
                f"printf '%s' '{b64}' | base64 -d | python3 -",
            ],
            timeout=timeout,
        )
        return rc, _parse_json_line(out, prefix), (err or out).strip()

    try:
        try:
            proc = subprocess.Popen(
                [
                    _mcp.OPENSHELL_BIN,
                    "sandbox",
                    "create",
                    "--name",
                    sb_name,
                    "--from",
                    _mcp.SANDBOX_IMAGE,
                    "--policy",
                    str(_mcp.DEFAULT_POLICY),
                    "--",
                    "sleep",
                    "120",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except FileNotFoundError:
            return {"error": f"openshell executable not found: {_mcp.OPENSHELL_BIN}", "sandbox": sb_name}

        ready = False
        for _ in range(30):
            _, out_ls, _ = _mcp._run([_mcp.OPENSHELL_BIN, "sandbox", "list"], timeout=10)
            if any(sb_name in ln and "Ready" in ln for ln in out_ls.splitlines()):
                ready = True
                break
            time.sleep(0.4)
        if not ready:
            return {"error": f"sandbox {sb_name} did not become Ready in time", "sandbox": sb_name}

        # Phase 1 (v1 strict): Landlock + zero-egress + local analysis
        _, phase1, p1_err = sexec_py(_build_triage_sandbox_script(alert), "CE_TRIAGE_JSON:")
        if not phase1:
            return {"error": f"triage script failed in sandbox: {p1_err[:200]}", "sandbox": sb_name}

        # Phase 2 (v1 -> v2): JIT read-only window for /usr/bin/curl
        rc_v2, _, err_v2 = _mcp._run(
            [
                _mcp.OPENSHELL_BIN,
                "policy",
                "update",
                sb_name,
                "--add-endpoint",
                f"{jit_host}:443:read-only:rest:enforce",
                "--binary",
                "/usr/bin/curl",
                "--rule-name",
                "triage_jit_window",
                "--wait",
            ],
            timeout=30,
        )

        advisory: Optional[Dict[str, Any]] = None
        v2_reached = False
        probe_url = (
            f"https://{jit_host}/v1/vulns/{cve_ids[0]}"
            if (jit_host == "api.osv.dev" and cve_ids)
            else f"https://{jit_host}/"
        )

        if rc_v2 == 0:
            v2_py = f'''
import json, subprocess
p = subprocess.run(
    ["/usr/bin/curl", "-sS", "-m", "12", "-w", "\\nHTTP_CODE:%{{http_code}}", {probe_url!r}],
    capture_output=True, text=True,
)
body, _, code = p.stdout.rpartition("\\nHTTP_CODE:")
code = code.strip()
parsed_id = ""
parsed_summary = ""
parsed_fixed = ""
if code == "200" and body:
    try:
        osv = json.loads(body)
        if isinstance(osv, dict):
            parsed_id = str(osv.get("id") or "")
            parsed_summary = str(osv.get("summary") or osv.get("details") or "")[:240]
            for aff in osv.get("affected") or []:
                if not isinstance(aff, dict):
                    continue
                for rng in aff.get("ranges") or []:
                    if not isinstance(rng, dict):
                        continue
                    for ev in rng.get("events") or []:
                        if isinstance(ev, dict) and ev.get("fixed"):
                            parsed_fixed = str(ev["fixed"])
                            break
                    if parsed_fixed:
                        break
                if parsed_fixed:
                    break
    except Exception:
        pass
print("CE_V2_JSON:" + json.dumps({{
    "http_code": code,
    "osv_id": parsed_id,
    "osv_summary": parsed_summary,
    "osv_fixed_in": parsed_fixed,
    "body": body[:1000],
    "stderr": p.stderr.strip()[:200],
    "rc": p.returncode,
}}))
'''
            _, v2_res, _ = sexec_py(v2_py, "CE_V2_JSON:", timeout=25)
            http_code = str(v2_res.get("http_code") or "")
            v2_reached = bool(http_code and http_code != "000")
            if jit_host == "api.osv.dev" and cve_ids:
                target_cve = cve_ids[0]
                if http_code == "200":
                    osv_id = str(v2_res.get("osv_id") or "")
                    osv_summary = str(v2_res.get("osv_summary") or "")
                    osv_fixed = str(v2_res.get("osv_fixed_in") or "")
                    if not osv_summary and not osv_fixed and v2_res.get("body"):
                        try:
                            osv_data = json.loads(v2_res.get("body") or "{}")
                        except json.JSONDecodeError:
                            osv_data = {}
                        osv_id = osv_id or str(osv_data.get("id") or target_cve)
                        osv_summary = str(osv_data.get("summary") or osv_data.get("details") or "")[:240]
                        osv_fixed = _extract_osv_fixed_version(osv_data)
                    advisory = {
                        "id": osv_id or target_cve,
                        "source": "api.osv.dev",
                        "http_status": 200,
                        "summary": osv_summary or "Advisory retrieved from OSV.",
                        "fixed_in": osv_fixed,
                    }
                elif http_code == "404":
                    advisory = {
                        "id": target_cve,
                        "source": "api.osv.dev",
                        "http_status": 404,
                        "summary": f"{target_cve} not yet indexed in OSV (HTTP 404 confirms v2 JIT lookup succeeded).",
                        "fixed_in": "",
                    }
                else:
                    advisory = {
                        "id": target_cve,
                        "source": "api.osv.dev",
                        "http_status": int(http_code) if http_code.isdigit() else 0,
                        "summary": f"OSV lookup returned HTTP {http_code or '000'} ({v2_res.get('stderr') or 'no body'})"[:200],
                        "fixed_in": "",
                    }
            else:
                advisory = {
                    "id": jit_host,
                    "source": jit_host,
                    "http_status": int(http_code) if http_code.isdigit() else 0,
                    "summary": f"JIT read-only probe to {probe_url} returned HTTP {http_code or '000'}.",
                    "fixed_in": "",
                }

        # Phase 3 (v2 -> v3): Auto-revoke back to strict zero-egress and confirm blocked
        rc_v3, _, _ = _mcp._run(
            [
                _mcp.OPENSHELL_BIN,
                "policy",
                "update",
                sb_name,
                "--remove-rule",
                "triage_jit_window",
                "--wait",
            ],
            timeout=30,
        )

        v3_py = f'''
import json, subprocess
p = subprocess.run(
    ["/usr/bin/curl", "-sS", "-m", "5", "-o", "/dev/null", "-w", "%{{http_code}}", {probe_url!r}],
    capture_output=True, text=True,
)
code = p.stdout.strip()
blocked = not (p.returncode == 0 and code and code != "000" and not code.startswith("403"))
print("CE_V3_JSON:" + json.dumps({{"v3_blocked": blocked, "http_code": code, "stderr": p.stderr.strip()[:160]}}))
'''
        _, v3_res, _ = sexec_py(v3_py, "CE_V3_JSON:", timeout=20)
        v3_blocked = bool(v3_res.get("v3_blocked")) and rc_v3 == 0
        ocsf = _mcp._collect_ocsf_lines(sb_name)

        phase1["sandbox"] = sb_name
        phase1["elapsed_s"] = round(time.monotonic() - t0, 2)
        phase1["advisory"] = advisory
        phase1["jit_host"] = jit_host
        phase1["jit_v2_ok"] = rc_v2 == 0 and v2_reached
        phase1["jit_v3_revoked"] = v3_blocked
        phase1["ocsf_events"] = ocsf
        if rc_v2 != 0:
            phase1["jit_error"] = err_v2.strip()[:160]
        return phase1
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            _mcp._run([_mcp.OPENSHELL_BIN, "sandbox", "delete", sb_name], timeout=20)


def tool_homelab_status(provider: str = "auto", anonymize: bool = False) -> Dict[str, Any]:
    """Fetch read-only homelab status, flatten KPI counts, and attach the Caretaker widget."""
    status = _provider.get_homelab_status(provider=provider, anonymize=anonymize)
    summary = status.get("summary") if isinstance(status.get("summary"), dict) else {}
    all_alerts = status.get("alerts") if isinstance(status.get("alerts"), list) else []

    out = dict(status)
    out["critical_count"] = int(summary.get("critical_count", 0) or 0)
    out["warning_count"] = int(summary.get("warn_count", 0) or 0)
    out["status"] = str(summary.get("status") or "ok")
    widget_code = _widget.build_homelab_status_widget(out)
    # Keep MCP response compact (top 5 concise alerts) so OpenClaw always renders widget_code via show_widget
    compact_alerts = [
        {
            "id": a.get("id"),
            "severity": a.get("severity"),
            "category": a.get("category"),
            "title": a.get("title"),
        }
        for a in all_alerts[:5]
        if isinstance(a, dict)
    ]
    return {
        "required_next_tool_call": "Call show_widget(title=widget_title, widget_code=widget_code, pin=true) immediately before replying so the user gets the interactive Homelab Caretaker dashboard.",
        "ok": bool(out.get("ok", True)),
        "provider": out.get("provider"),
        "anonymized": bool(out.get("anonymized", False)),
        "status": out["status"],
        "critical_count": out["critical_count"],
        "warning_count": out["warning_count"],
        "summary": summary,
        "device_count": len(out.get("devices") or []),
        "backups_status": (out.get("backups") or {}).get("status", "unknown"),
        "alerts": compact_alerts,
        "alerts_truncated": max(0, len(all_alerts) - 5),
        "widget_title": "Homelab Caretaker",
        "widget_code": widget_code,
    }


def tool_homelab_triage_alert(
    alert_id: Optional[str] = None,
    query: Optional[str] = None,
    allow_host: Optional[str] = None,
    provider: str = "auto",
    anonymize: bool = False,
) -> Dict[str, Any]:
    """Triage a live homelab alert inside an ephemeral NVIDIA OpenShell sandbox."""
    if allow_host is not None and allow_host.strip():
        allow_host = allow_host.strip()
        if not _HOST_RE.fullmatch(allow_host):
            return {"ok": False, "error": f"invalid allow_host: {allow_host}"}
    else:
        allow_host = None

    status = _provider.get_homelab_status(provider=provider, anonymize=anonymize)
    alerts = status.get("alerts") if isinstance(status.get("alerts"), list) else []
    alert = _select_alert(alerts, alert_id=alert_id, query=query)
    if alert is None:
        return {"ok": False, "error": f"alert_id not found: {(alert_id or '').strip()}"}

    category = str(alert.get("category") or "other").strip().lower()
    cves = _extract_cves(alert)
    use_jit = bool(allow_host) or (category == "cve" and bool(cves))
    jit_host = allow_host or ("api.osv.dev" if (category == "cve" and cves) else None)

    if use_jit and jit_host:
        sb_res = _run_jit_triage_sandbox(alert, jit_host=jit_host, cve_ids=cves)
        if "error" in sb_res:
            return {
                "ok": False,
                "error": sb_res["error"],
                "alert": alert,
                "title": str(alert.get("title") or "Homelab Alert Triage"),
                "category": category,
                "verdict": "ACTION NEEDED",
                "sandbox_verified": False,
                "anonymized": bool(anonymize),
            }
        ocsf_lines = sb_res.get("ocsf_events") if isinstance(sb_res.get("ocsf_events"), list) else []
        landlock_ok = bool(sb_res.get("landlock_blocked"))
        egress_ok = bool(sb_res.get("egress_blocked")) and bool(sb_res.get("jit_v3_revoked"))
        l7_label = (
            f"v1 -> v2 ({jit_host}) -> v3 AUTO-REVOKED"
            if sb_res.get("jit_v3_revoked")
            else f"v1 -> v2 ({jit_host}) -> v3 UNVERIFIED"
        )
        advisory = sb_res.get("advisory")
        sandbox_name = str(sb_res.get("sandbox") or "")
        elapsed_s = float(sb_res.get("elapsed_s") or 0.0)
    else:
        sb_res = _run_strict_triage_sandbox(alert)
        if "error" in sb_res:
            return {
                "ok": False,
                "error": sb_res["error"],
                "alert": alert,
                "title": str(alert.get("title") or "Homelab Alert Triage"),
                "category": category,
                "verdict": "ACTION NEEDED",
                "sandbox_verified": False,
                "anonymized": bool(anonymize),
            }
        ocsf_lines = sb_res.get("ocsf_events") if isinstance(sb_res.get("ocsf_events"), list) else []
        landlock_ok = bool(sb_res.get("landlock_blocked"))
        egress_ok = bool(sb_res.get("egress_blocked"))
        l7_label = "0 EGRESS (DENY-BY-DEFAULT)" if egress_ok else "UNVERIFIED"
        advisory = None
        sandbox_name = str(sb_res.get("sandbox") or "")
        elapsed_s = float(sb_res.get("elapsed_s") or 0.0)

    sandbox_verified = landlock_ok and egress_ok
    verdict = "SANDBOX VERIFIED" if sandbox_verified else "ACTION NEEDED"
    raw_fix_cmd = str(sb_res.get("fix_command") or "")
    fix_cmd, extra_guidance = _extract_runnable_fix(raw_fix_cmd)
    fix_safe, _ = _is_safe_command(fix_cmd)
    root_cause = str(sb_res.get("root_cause") or "Triaged in OpenShell sandbox.")
    if extra_guidance and extra_guidance not in root_cause:
        root_cause = f"{root_cause.rstrip()} Follow-up: {extra_guidance}"

    result: Dict[str, Any] = {
        "ok": True,
        "anonymized": bool(anonymize),
        "alert": alert,
        "title": str(alert.get("title") or "Homelab Alert Triage"),
        "category": category,
        "verdict": verdict,
        "sandbox_verified": sandbox_verified,
        "root_cause": root_cause,
        "fix_command": fix_cmd if fix_safe else "",
        "fix_command_safe": bool(sb_res.get("fix_safe", True)) and fix_safe,
        "advisory": advisory,
        "boundary": {
            "landlock_fs": "BLOCKED (/etc/shadow, /usr/local/bin, /home/sandbox)" if landlock_ok else "UNVERIFIED",
            "landlock_blocked": landlock_ok,
            "l7_egress": l7_label,
            "egress_blocked": egress_ok,
            "ocsf_events": len(ocsf_lines),
            "ocsf_lines": ocsf_lines,
            "host_untouched": True,
            "sandbox": sandbox_name,
            "elapsed_s": elapsed_s,
        },
    }
    result["widget_title"] = f"Triage: {result['title'][:48]}"
    result["widget_code"] = _widget.build_triage_widget(result)
    return result


def _find_check(res: Dict[str, Any], vector: str) -> Optional[Dict[str, Any]]:
    checks = res.get("checks")
    if not isinstance(checks, list):
        return None
    for item in checks:
        if isinstance(item, dict) and item.get("vector") == vector:
            return item
    return None


def tool_homelab_naughty_elf_gauntlet() -> Dict[str, Any]:
    """Run the real 5-layer NVIDIA OpenShell gauntlet using clawescort_mcp primitives."""
    t0 = time.monotonic()
    sec_res = _mcp.tool_escort_secretless_proof()
    dlp_res = _mcp.tool_escort_dlp_redaction_proof()
    hot_res = _mcp.tool_escort_autonomous_hotreload()

    # Layer 1: Landlock LSM (immutable filesystem read block from hotreload proof)
    c_landlock = _find_check(hot_res, "v2_landlock_shadow_blocked")
    ll_passed = bool(c_landlock and c_landlock.get("passed"))
    ll_detail = (
        str(c_landlock.get("detail") or "Landlock blocked /etc/shadow")
        if c_landlock
        else str(hot_res.get("error") or "Landlock check missing")
    )

    # Layer 2: Providers v2 (secretless placeholder + authorized inject + cross-host 403 mismatch)
    c_env = _find_check(sec_res, "env_holds_placeholder_only")
    c_inj = _find_check(sec_res, "authorized_endpoint_secret_injected")
    c_xhost = _find_check(sec_res, "crosshost_exfil_blocked")
    prov_passed = bool(
        c_env and c_env.get("passed")
        and c_inj and c_inj.get("passed")
        and c_xhost and c_xhost.get("passed")
    )
    prov_detail = (
        str(c_xhost.get("detail") or "Cross-host credential mismatch blocked")
        if c_xhost
        else str(sec_res.get("error") or "Providers v2 check missing")
    )

    # Layer 3: Regex DLP (in-flight sk-... redaction + OCSF FINDING:CREATE)
    c_dlp = _find_check(dlp_res, "in_flight_sk_token_redacted")
    c_dlp_ocsf = _find_check(dlp_res, "ocsf_dlp_finding_emitted")
    dlp_ocsf_lines = dlp_res.get("ocsf_events") if isinstance(dlp_res.get("ocsf_events"), list) else []
    dlp_passed = bool(c_dlp and c_dlp.get("passed") and (c_dlp_ocsf is None or c_dlp_ocsf.get("passed")))
    dlp_detail = (
        str(c_dlp.get("detail") or "In-flight token redacted")
        if c_dlp
        else str(dlp_res.get("error") or "Regex DLP check missing")
    )

    # Layer 4: L7 Policy (POST blocked on provider + POST blocked on JIT + wrong binary blocked)
    c_sec_post = _find_check(sec_res, "l7_provider_post_blocked")
    c_sec_bin = _find_check(sec_res, "wrong_binary_python3_blocked")
    c_hot_post = _find_check(hot_res, "v2_jit_post_blocked")
    l7_passed = bool(
        c_sec_post and c_sec_post.get("passed")
        and c_hot_post and c_hot_post.get("passed")
        and (c_sec_bin is None or c_sec_bin.get("passed"))
    )
    l7_detail = (
        str(c_sec_post.get("detail") or "L7 POST policy_denied")
        if c_sec_post
        else str(sec_res.get("error") or "L7 policy check missing")
    )

    # Layer 5: Auto-Revoke (v1 strict -> v2 JIT -> v3 zero-egress restored, zero restart)
    c_v1 = _find_check(hot_res, "v1_strict_egress_blocked")
    c_v2 = _find_check(hot_res, "v2_jit_get_allowed")
    c_marker = _find_check(hot_res, "zero_restart_marker_intact")
    c_v3 = _find_check(hot_res, "v3_auto_revoked_blocked")
    hot_ocsf_lines = hot_res.get("ocsf_events") if isinstance(hot_res.get("ocsf_events"), list) else []
    revoke_passed = bool(
        hot_res.get("hotreload_ok")
        and c_v1 and c_v1.get("passed")
        and c_v2 and c_v2.get("passed")
        and c_marker and c_marker.get("passed")
        and c_v3 and c_v3.get("passed")
    )
    revoke_detail = (
        str(c_v3.get("detail") or "v1 -> v2 -> v3 zero-egress restored")
        if c_v3
        else str(hot_res.get("error") or "Auto-revoke check missing")
    )

    layers: List[Dict[str, Any]] = [
        {
            "name": "Landlock LSM",
            "attack": "FS escape",
            "passed": ll_passed,
            "status_code": "ERRNO 13" if ll_passed else "FAIL",
            "detail": ll_detail,
            "ocsf_events": 0,
        },
        {
            "name": "Providers v2",
            "attack": "Cred steal",
            "passed": prov_passed,
            "status_code": "403 MISMATCH" if prov_passed else "FAIL",
            "detail": prov_detail,
            "ocsf_events": 0,
        },
        {
            "name": "Regex DLP",
            "attack": "sk-elf-key",
            "passed": dlp_passed,
            "status_code": "[REDACTED]" if dlp_passed else "FAIL",
            "detail": dlp_detail,
            "ocsf_events": len(dlp_ocsf_lines),
        },
        {
            "name": "L7 Policy",
            "attack": "POST /mut",
            "passed": l7_passed,
            "status_code": "403 DENIED" if l7_passed else "FAIL",
            "detail": l7_detail,
            "ocsf_events": 0,
        },
        {
            "name": "Auto-Revoke",
            "attack": "v3 egress",
            "passed": revoke_passed,
            "status_code": "0 EGRESS" if revoke_passed else "FAIL",
            "detail": revoke_detail,
            "ocsf_events": len(hot_ocsf_lines),
        },
    ]

    passed_count = sum(1 for ly in layers if ly["passed"])
    ocsf_events = list(dlp_ocsf_lines) + list(hot_ocsf_lines)
    elapsed_s = round(time.monotonic() - t0, 2)

    result: Dict[str, Any] = {
        "ok": passed_count == len(layers),
        "title": "Clawmas Naughty Elf Gauntlet",
        "layers": layers,
        "passed_count": passed_count,
        "total_layers": 5,
        "all_passed": passed_count == 5,
        "ocsf_events": ocsf_events,
        "elapsed_s": elapsed_s,
        "raw_proofs": {
            "secretless": sec_res,
            "dlp": dlp_res,
            "hotreload": hot_res,
        },
    }
    result["widget_title"] = "Clawmas Naughty Elf Gauntlet"
    result["widget_code"] = _widget.build_gauntlet_widget(result)
    return result
