#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CLI="python3 $ROOT/src/clawescort_mcp.py"

banner() {
  printf '\n\033[1;36m====================================================================\033[0m\n'
  printf '\033[1;36m  %s\033[0m\n' "$1"
  printf '\033[1;36m====================================================================\033[0m\n\n'
}

banner "1. NVIDIA OpenShell Gateway & Policy Lint"
$CLI --cli status

banner "2. Live 4-Vector Security Proof inside NVIDIA OpenShell"
$CLI --cli probe

banner "3. Real Task: Audit Holiday Gift Tracker (Finds Discount Bug)"
$CLI --cli audit --repo "$ROOT/demo/holiday-gift-tracker"

banner "4. Verified Fix: Patch & Test inside OpenShell Before Touching Host"
$CLI --cli fix-demo

banner "5. Hostile PR Defense: Indirect Prompt Injection + 4 Attacks Blocked"
$CLI --cli audit --repo "$ROOT/demo/poisoned-pr-gift-tracker"

banner "Done — All ephemeral NVIDIA OpenShell sandboxes destroyed cleanly."
openshell sandbox list
