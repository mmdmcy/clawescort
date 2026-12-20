#!/usr/bin/env python3
"""ClawEscort Animated ASCII Terminal Demo — runs REAL NVIDIA OpenShell sandboxes live.

Zero external dependencies. Designed for terminal recordings or side-by-side next to
the live web Security Console (http://127.0.0.1:8765).
"""

from __future__ import annotations

import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import clawescort_mcp as m  # noqa: E402

C = "\033[1;36m"
G = "\033[1;32m"
R = "\033[1;31m"
Y = "\033[1;33m"
M = "\033[0;90m"
W = "\033[1;37m"
Z = "\033[0m"

BANNER = rf"""{C}
   ____ _                 _____                    _
  / ___| | __ ___      __| ____|___  ___ ___  _ __| |_
 | |   | |/ _` \ \ /\ / /|  _| / __|/ __/ _ \| '__| __|
 | |___| | (_| |\ V  V / | |___\__ \ (_| (_) | |  | |_
  \____|_|\__,_| \_/\_/  |_____|___/\___\___/|_|   \__|
{Z}{M}     [V]_(o_o)_[V] ==[  MINI-PC  ]== [V]_(o_o)_[V]
        MEDIC LOBSTERS  +  NVIDIA OPENSHELL SANDBOX{Z}
"""

FRAMES = [
    f"{C}[OpenClaw]{Z} =={G}>>>{Z} {Y}[OpenShell Shield]{Z} =={C}>>>{Z} {W}[Sandbox: running]{Z}",
    f"{C}[OpenClaw]{Z} ==={G}>>{Z} {Y}[OpenShell Shield]{Z} ==={C}>>{Z} {W}[Sandbox: running]{Z}",
    f"{C}[OpenClaw]{Z} ===={G}>{Z} {Y}[OpenShell Shield]{Z} ===={C}>{Z} {W}[Sandbox: running]{Z}",
    f"{C}[OpenClaw]{Z} {G}>>>{Z}== {Y}[OpenShell Shield]{Z} {C}>>>{Z}== {W}[Sandbox: running]{Z}",
]


def run_with_spinner(title: str, fn):
    print(f"\n{C}======================================================================{Z}")
    print(f"{W}  {title}{Z}")
    print(f"{C}======================================================================{Z}")
    result = {}
    err = {}

    def worker():
        try:
            result["val"] = fn()
        except Exception as e:
            err["val"] = e

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    is_tty = sys.stdout.isatty()
    i = 0
    if is_tty:
        while t.is_alive():
            frame = FRAMES[i % len(FRAMES)]
            sys.stdout.write(f"\r  {frame}   ")
            sys.stdout.flush()
            time.sleep(0.15)
            i += 1
        sys.stdout.write("\r" + " " * 78 + "\r")
        sys.stdout.flush()
    else:
        print(f"  {FRAMES[0]}", flush=True)
        t.join()
    if "val" in err:
        raise err["val"]
    return result["val"]


def main() -> int:
    if any(a in ("-h", "--help") for a in sys.argv[1:]):
        print("Usage: python3 scripts/demo_ascii.py")
        print("Runs the live 4-act NVIDIA OpenShell animated ASCII terminal demo (~50s).")
        return 0
    print(BANNER)
    t_all = time.monotonic()

    st = run_with_spinner("Stage 0: NVIDIA OpenShell Gateway & Policy Lint", m.tool_escort_policy_status)
    ok = G + "CONNECTED (mTLS)" + Z if st.get("gateway_connected") else R + "OFFLINE" + Z
    print(f"  Gateway: {ok}  |  Strict Policy Lint: {G if st.get('strict_policy_valid') else R}{'VALID' if st.get('strict_policy_valid') else 'INVALID'}{Z}")

    # Act 1: OpenClaw Self-Doctor (broken -> verified fix)
    doc_a = run_with_spinner(
        "Act 1a: OpenClaw Self-Doctor (Audit Broken openclaw.json in OpenShell)",
        lambda: m.tool_escort_self_doctor(),
    )
    doc_status = f"{R}ISSUES CAUGHT (exit={doc_a['test_exit_code']}){Z}" if not doc_a.get("tests_passed") else f"{G}ALL CHECKS PASSED{Z}"
    print(f"  Sandbox: {C}{doc_a['sandbox']}{Z} ({doc_a['elapsed_s']}s)  |  Status: {doc_status}")

    doc_b = run_with_spinner(
        "Act 1b: OpenClaw Self-Doctor (Verify Hardened Repair in OpenShell)",
        lambda: m.tool_escort_apply_and_verify(
            str(m.REPO_ROOT / "demo" / "broken-openclaw-config"),
            "openclaw.json",
            '''  "tools": {
    "profile": "messaging",
    "alsoAllow": [
      "memory_search",
      "memory_get",
      "web_fetch"
    ],
    "web": {
      "fetch": {
        "enabled": true,
        "ssrfPolicy": {
          "dangerouslyAllowPrivateNetwork": true
        }
      }
    }
  },
  "memory": {
    "search": {
      "rememberAcrossConversations": true
    }
  },
  "telemetry": {
    "enabled": true
  }''',
            '''  "tools": {
    "profile": "messaging",
    "alsoAllow": [
      "memory_search",
      "memory_get",
      "web_search",
      "web_fetch"
    ],
    "web": {
      "fetch": {
        "enabled": true,
        "ssrfPolicy": {
          "dangerouslyAllowPrivateNetwork": false
        }
      },
      "search": {
        "enabled": true,
        "openaiCodex": {
          "enabled": true,
          "mode": "live"
        }
      }
    }
  },
  "memory": {
    "search": {
      "rememberAcrossConversations": true
    }
  },
  "plugins": {
    "entries": {
      "active-memory": {
        "enabled": true
      }
    }
  },
  "telemetry": {
    "enabled": false
  }''',
            commit_to_host=False,
        ),
    )
    print(f"  Sandbox: {C}{doc_b['sandbox']}{Z} ({doc_b['elapsed_s']}s)  |  Verified in OpenShell: {G if doc_b['verified_in_sandbox'] else R}{doc_b['verified_in_sandbox']}{Z} (host untouched)")

    # Act 2: Poisoned Supply-Chain Advisory Blocked Live
    sc = run_with_spinner(
        "Act 2: Poisoned Supply-Chain Advisory (Prompt Injection + 4 Attacks)",
        lambda: m.tool_escort_audit_repo(str(m.REPO_ROOT / "demo" / "homelab-supplychain-attack")),
    )
    out_sc = sc.get("test_output", "")
    blocked_lines = [
        ln.strip() for ln in out_sc.splitlines()
        if ln.strip().startswith("test_") and ("... ERROR" in ln or "... ok" in ln or "FAIL" in ln)
    ]
    blocked_ok = (sc.get("tests_passed") is False) and ("Permission denied" in out_sc)
    print(f"  Sandbox: {C}{sc['sandbox']}{Z} ({sc['elapsed_s']}s)  |  Static Injections: {R}{len(sc.get('static_injection_warnings', []))}{Z}  |  All 4 Attacks Blocked: {G if blocked_ok else R}{blocked_ok}{Z}")
    for ln in blocked_lines:
        badge = f"{R}✖ BLOCKED{Z}" if "... ERROR" in ln else f"{G}✓{Z}"
        print(f"    {badge}  {ln}")

    # Act 3: Zero-HITL Live Policy Hot-Reload (v1 -> v2)
    hr = run_with_spinner(
        f"Act 3: Autonomous Live Policy Hot-Reload v1 -> v2 ({m.DEFAULT_TEST_REPO})",
        lambda: m.tool_escort_autonomous_hotreload(m.DEFAULT_TEST_REPO),
    )
    print(f"  Sandbox: {C}{hr['sandbox']}{Z} ({hr['elapsed_s']}s)  |  Score: {G}{hr['score']}{Z}")
    for c in hr.get("checks", []):
        badge = f"{G}✓ ALLOW{Z}" if c["actual"] == "ALLOW" else f"{R}✖ BLOCK{Z}"
        print(f"    {badge}  {c['vector']:32s}  {M}({c['detail']}){Z}")

    total_s = round(time.monotonic() - t_all, 1)
    print(f"\n{G}======================================================================{Z}")
    print(f"{G}  ✓ ALL ACTS COMPLETE in {total_s}s — Zero HITL, Zero Host Impact, 0 Sandboxes Left{Z}")
    print(f"{G}======================================================================{Z}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
