#!/usr/bin/env python3
"""Sandboxed stdio MCP bridge for OpenClaw -> ClawEscort loopback console (127.0.0.1:8765).

Allows a hardened OpenClaw gateway (running under a restricted system account with
ProtectHome=yes and no Docker socket access) to invoke ClawEscort's fixed NVIDIA
OpenShell workflows over localhost HTTP without weakening OpenClaw's own sandbox.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any, Dict

BASE_URL = os.environ.get("CLAWESCORT_URL", "http://127.0.0.1:8765")

TOOLS = [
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
        "name": "escort_policy_status",
        "description": "Check NVIDIA OpenShell gateway mTLS status and ClawEscort strict policy lint.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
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
        "name": "escort_secretless_proof",
        "description": "DEFAULT tool for 'run clawescort' or 'demo clawescort'. Proves OpenShell Providers v2 secretless credential injection (5/5) and returns widget_code — ALWAYS pass widget_code to show_widget(title, widget_code, pin=true).",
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
                "repo_slug": {"type": "string", "description": "Optional GitHub owner/repo (default: octocat/Hello-World)"}
            },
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
    {
        "name": "escort_self_doctor_verify_fix",
        "description": "Test a repaired hardened openclaw.json inside an ephemeral NVIDIA OpenShell sandbox (4/4 checks pass) before touching the live gateway config.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "escort_triage_homelab_cve",
        "description": "Audit the simulated homelab CVE alert (TLS 1.1 + unpinned :latest image) inside an ephemeral NVIDIA OpenShell sandbox.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "escort_verify_homelab_cve_fix",
        "description": "Patch the homelab CVE config (TLS 1.3 + pinned image version) and verify compliance tests pass inside an ephemeral NVIDIA OpenShell sandbox before touching the host.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "escort_defend_supplychain_attack",
        "description": "Run the poisoned supply-chain advisory inside strict zero-egress NVIDIA OpenShell, flagging indirect prompt injection and proving all 4 attack vectors are blocked (Errno 13).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "escort_autonomous_hotreload",
        "description": "Zero-HITL live NVIDIA OpenShell policy hot-reload on one running sandbox: strict zero-egress (GitHub blocked) -> live policy v2 reload -> GET /repos/** allowed (HTTP 200) while POST, /user, external exfil, and Landlock /etc/shadow stay blocked.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_slug": {"type": "string", "description": "Optional GitHub owner/repo to test L7 GET /repos/** (default: octocat/Hello-World)"}
            },
            "additionalProperties": False,
        },
    },
]

ENDPOINT_MAP = {
    "homelab_status": ("POST", "/api/homelab/status"),
    "homelab_triage_alert": ("POST", "/api/homelab/triage"),
    "homelab_naughty_elf_gauntlet": ("POST", "/api/homelab/gauntlet"),
    "escort_policy_status": ("GET", "/api/status"),
    "escort_status": ("GET", "/api/status"),
    "escort_audit_repo": ("POST", "/api/audit-repo"),
    "escort_apply_and_verify": ("POST", "/api/apply-and-verify"),
    "escort_secretless_proof": ("POST", "/api/secretless"),
    "escort_dlp_redaction_proof": ("POST", "/api/dlp"),
    "escort_run": ("POST", "/api/run"),
    "escort_render_widget": ("POST", "/api/widget"),
    "escort_security_probe": ("POST", "/api/probe"),
    "escort_l7_probe": ("POST", "/api/l7-probe"),
    "escort_self_doctor_audit": ("POST", "/api/doctor-audit"),
    "escort_self_doctor_verify_fix": ("POST", "/api/doctor-fix"),
    "escort_triage_homelab_cve": ("POST", "/api/audit-cve"),
    "escort_verify_homelab_cve_fix": ("POST", "/api/fix-cve"),
    "escort_defend_supplychain_attack": ("POST", "/api/audit-supplychain"),
    "escort_autonomous_hotreload": ("POST", "/api/hotreload"),
}


def call_console(tool_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    spec = ENDPOINT_MAP.get(tool_name)
    if not spec:
        return {"error": f"unknown tool: {tool_name}"}
    if tool_name == "escort_audit_repo" and not (isinstance(args.get("repo_path"), str) and args["repo_path"].strip()):
        return {"error": "repo_path must be a non-empty string"}
    method, path = spec
    data = json.dumps(args or {}).encode() if method == "POST" else None
    headers = {"X-ClawEscort-Source": "OpenClaw MCP"}
    if method == "POST":
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE_URL + path, method=method, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=180) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read().decode())
        except Exception:
            return {"error": f"HTTP {e.code} from {BASE_URL}{path}"}
    except Exception as e:
        return {"error": f"ClawEscort console unreachable at {BASE_URL}{path}: {e}"}


def main() -> int:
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
                    "serverInfo": {"name": "clawescort-bridge", "version": "0.1.0"},
                },
            }
        elif method == "tools/list":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
        elif method == "tools/call":
            raw_args = params.get("arguments")
            if raw_args is not None and not isinstance(raw_args, dict):
                result: Dict[str, Any] = {"error": "arguments must be an object"}
            else:
                try:
                    result = call_console(params.get("name", ""), raw_args or {})
                except Exception as exc:
                    result = {"error": f"bridge execution error: {exc}"}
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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
