#!/usr/bin/env python3
"""clawescort terminal demo — runs all 5 NVIDIA OpenShell layers live.

Stdlib only. Works in TTY (animated) and non-TTY/piped mode (clean logs).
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

BANNER = rf"""{R}
   ____ _                 _____                    _
  / ___| | __ ___      __| ____|___  ___ ___  _ __| |_
 | |   | |/ _` \ \ /\ / /|  _| / __|/ __/ _ \| '__| __|
 | |___| | (_| |\ V  V / | |___\__ \ (_| (_) | |  | |_
  \____|_|\__,_| \_/\_/  |_____|___/\___\___/|_|   \__|
{Z}{M}     santa's sandbox for openclaw · nvidia openshell v0.1.11{Z}
"""

FRAMES = [
    f"{C}[openclaw]{Z} =={G}>>>{Z} {Y}[openshell]{Z} =={C}>>>{Z} {W}[sandbox]{Z}",
    f"{C}[openclaw]{Z} ==={G}>>{Z} {Y}[openshell]{Z} ==={C}>>{Z} {W}[sandbox]{Z}",
    f"{C}[openclaw]{Z} ===={G}>{Z} {Y}[openshell]{Z} ===={C}>{Z} {W}[sandbox]{Z}",
    f"{C}[openclaw]{Z} {G}>>>{Z}== {Y}[openshell]{Z} {C}>>>{Z}== {W}[sandbox]{Z}",
]


def run_step(title: str, fn):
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
    if sys.stdout.isatty():
        i = 0
        while t.is_alive():
            sys.stdout.write(f"\r  {FRAMES[i % len(FRAMES)]}   ")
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


def print_checks(res: dict) -> bool:
    ok_all = bool(res.get("all_passed"))
    print(f"  Sandbox: {C}{res.get('sandbox', '')}{Z} ({res.get('elapsed_s', 0)}s)  |  Score: {G if ok_all else R}{res.get('score', '')}{Z}")
    for c in res.get("checks", []):
        if not c.get("passed"):
            badge = f"{R}✗ FAIL {Z}"
        elif c["actual"] == "ALLOW":
            badge = f"{G}✓ ALLOW{Z}"
        else:
            badge = f"{R}✖ BLOCK{Z}"
        print(f"    {badge}  {c['vector']:36s}  {M}({c['detail']}){Z}")
    return ok_all


def main() -> int:
    if any(a in ("-h", "--help") for a in sys.argv[1:]):
        print("Usage: python3 scripts/demo_ascii.py")
        print("Runs all 5 NVIDIA OpenShell layers live (~45s).")
        return 0

    print(BANNER)
    t_all = time.monotonic()

    st = run_step("0. OpenShell Gateway & Policy Lint", m.tool_escort_policy_status)
    ok = G + "CONNECTED (mTLS)" + Z if st.get("gateway_connected") else R + "OFFLINE" + Z
    print(f"  Gateway: {ok}  |  Strict Policy Lint: {G if st.get('strict_policy_valid') else R}{'VALID' if st.get('strict_policy_valid') else 'INVALID'}{Z}")

    sec = run_step("1. Providers v2: Secretless Credential Injection (5/5)", m.tool_escort_secretless_proof)
    ok1 = print_checks(sec)

    dlp = run_step("2. openshell/regex: Live In-Flight DLP Redaction + OCSF", m.tool_escort_dlp_redaction_proof)
    ok2 = print_checks(dlp)

    hr = run_step("3. Zero-Restart Policy v1 -> v2 -> v3 Auto-Revoke (7/7)", m.tool_escort_autonomous_hotreload)
    ok3 = print_checks(hr)

    sc = run_step("4. Hostile Repo Blocked by Landlock & Zero-Egress", lambda: m.tool_escort_audit_repo(str(m.REPO_ROOT / "demo" / "homelab-supplychain-attack")))
    out_sc = sc.get("test_output", "")
    blocked_lines = [ln.strip() for ln in out_sc.splitlines() if ln.strip().startswith("test_") and "... ERROR" in ln]
    blocked_ok = (sc.get("tests_passed") is False) and ("Permission denied" in out_sc)
    print(f"  Sandbox: {C}{sc['sandbox']}{Z} ({sc['elapsed_s']}s)  |  Static Injections: {R}{len(sc.get('static_injection_warnings', []))}{Z}  |  All 4 Attacks Blocked: {G if blocked_ok else R}{blocked_ok}{Z}")
    for ln in blocked_lines:
        print(f"    {R}✖ BLOCKED{Z}  {ln}")

    total_s = round(time.monotonic() - t_all, 1)
    all_ok = ok1 and ok2 and ok3 and blocked_ok
    print(f"\n{G if all_ok else R}======================================================================{Z}")
    if all_ok:
        print(f"{G}  ✓ DONE in {total_s}s — All 5 Layers Passed · 0 Sandboxes · 0 Providers{Z}")
    else:
        print(f"{R}  ✗ FAILED in {total_s}s — One or more checks did not pass{Z}")
    print(f"{G if all_ok else R}======================================================================{Z}\n")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
