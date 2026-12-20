#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CLI="python3 $ROOT/src/clawescort_mcp.py"

section() {
  printf '\n=== %s ===\n\n' "$1"
}

section "1. openshell gateway & policy lint"
$CLI --cli status

section "2. live policy hot-reload (strict -> github read-only)"
$CLI --cli hotreload

section "3. landlock + zero-egress probe"
$CLI --cli probe

section "4. audit broken service config"
$CLI --cli audit --repo "$ROOT/demo/homelab-cve-alert"

section "5. verify patch inside openshell (host untouched)"
$CLI --cli fix-demo

section "6. block hostile repo (prompt injection + 4 attacks)"
$CLI --cli audit --repo "$ROOT/demo/homelab-supplychain-attack"

section "done"
openshell sandbox list
