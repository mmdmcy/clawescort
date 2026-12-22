#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CLI="python3 $ROOT/src/clawescort_mcp.py"

section() {
  printf '\n=== %s ===\n\n' "$1"
}

section "1. openshell gateway & policy lint"
$CLI --cli status

section "2. providers v2: secretless credential injection (5/5)"
$CLI --cli secretless

section "3. openshell/regex: live in-flight dlp redaction + ocsf finding"
$CLI --cli dlp

section "4. zero-restart policy hot-reload + auto-revoke (v1 -> v2 -> v3, 7/7)"
$CLI --cli hotreload

section "5. audit broken service config & verify patch in openshell"
$CLI --cli audit --repo "$ROOT/demo/homelab-cve-alert"
$CLI --cli fix-demo

section "6. block hostile repo (prompt injection + 4 landlock/egress attacks)"
$CLI --cli audit --repo "$ROOT/demo/homelab-supplychain-attack"

section "done"
openshell sandbox list
openshell provider list
openshell profile list
