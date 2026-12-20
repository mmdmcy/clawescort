---
title: "clawescort: secretless, 5-layer NVIDIA OpenShell sandboxes for OpenClaw"
published: false
tags: openclawchallenge, nvidia, openshell, security
---

*Submission for the [OpenClaw Challenge: Round 2](https://dev.to/challenges/openclaw-2026-12-16) — **Workshop Wonders** and **North Pole Security: Best Implementation of NVIDIA OpenShell**.*

## What I Built

OpenClaw is great at auditing repos, running skills, and verifying fixes autonomously — which also means a single prompt-injected README or malicious ClawHub skill (like the ClawHavoc wave) can read host files, dump API keys from `env`, or phone home. While **NemoClaw** wraps the entire OpenClaw process inside one long-lived sandbox, `clawescort` lets any existing OpenClaw setup delegate individual untrusted repos, skills, and patches to **throwaway per-task OpenShell sandboxes** that spin up, enforce policy, and self-destruct on exit.

`clawescort` is a stdlib-only MCP server (`src/clawescort_mcp.py`), OpenClaw skill (`skill/SKILL.md`), and live SSE console (`src/clawescort_ui.py`) that isolates untrusted OpenClaw runs using **five real NVIDIA OpenShell `v0.1.11` enforcement layers**:

1. **Secretless Credential Injection (Providers v2 / `openshell-driver-db-credstore`):** Real API tokens stay in the OpenShell gateway. Inside the sandbox, `$ESCORT_API_TOKEN` is only an opaque placeholder (`openshell:resolve:env:...`). Calls to the authorized endpoint receive the real Bearer token injected out-of-band (`HTTP 200`); sending the placeholder to even an *allowed* second host fails closed with `403 credential_endpoint_mismatch`, `POST` returns `403 policy_denied`, and calling the exact same URL from `python3` instead of `/usr/bin/curl` fails with `Errno 13` (binary attribution).
2. **In-Flight Secret Scrubbing (`openshell/regex` supervisor middleware):** Even on an allowed outbound `POST`, `openshell/regex` (`mode: redact`, `on_error: fail_closed`) scrubs leaked `sk-...` tokens to `[REDACTED]` in flight and emits an OCSF `FINDING:CREATE [MED] "openai regex match"` event.
3. **Zero-Restart JIT Policy Window + Auto-Revoke (`v1 -> v2 -> v3`):** One running sandbox starts under strict zero-egress (`v1`, blocked in 4 ms), hot-reloads a read-only binary-attributed endpoint via `openshell policy update --wait` (`v2`, `HTTP 200`), and revokes back to zero-egress via `--remove-rule --wait` (`v3`, blocked again) while preserving in-container state.
4. **Landlock LSM + Verify-Before-Host-Write:** Untrusted repos upload via `openshell sandbox upload` into a read-only OS root (`/etc/shadow` and `/usr/local/bin` return `Errno 13`). `escort_apply_and_verify` only writes to the host after tests pass inside the sandbox.
5. **Live OCSF Security Telemetry:** Real `[OCSF]` lines from `openshell logs <sb> --source sandbox` stream into the console alongside SSE events triggered directly by OpenClaw MCP calls.

## Demo Video

*(Embed 90–120s recording here.)*

1. `0:00–0:15` — Hook: why running untrusted repos/skills in OpenClaw needs out-of-band containment, not prompt rules.
2. `0:15–0:55` — Live 5-layer run on `http://127.0.0.1:8765`: Providers v2 secretless creds (`5/5`, `403 credential_endpoint_mismatch`, binary attribution) → `openshell/regex` scrubbing `sk-...` to `[REDACTED]` + OCSF `FINDING:CREATE` → `v1 -> v2 -> v3` zero-restart auto-revoke (`7/7`).
3. `0:55–1:30` — OpenClaw calling `clawescort` over MCP to block a poisoned repo (prompt injection + 4 `Errno 13` blocks) and verify a clean fix inside OpenShell before touching the host.
4. `1:30–1:50` — `openshell sandbox list` & `openshell provider list` both empty; repo link.

## Code Repository

https://github.com/mmdmcy/clawescort

## Reproduce

```bash
git clone https://github.com/mmdmcy/clawescort.git
cd clawescort
docker build -t clawescort-sandbox:latest .
openshell profile lint -f policy/clawescort-provider-profile.yaml
openshell policy lint policy/clawescort-strict.yaml
openshell policy lint policy/clawescort-dlp-regex.yaml
python3 scripts/demo_ascii.py
```

## NVIDIA OpenShell Feedback (v0.1.11 / v0.1.13)

What worked well:
- `openshell_0.1.11-1_amd64.deb` installed CLI, Docker driver, systemd user gateway (`127.0.0.1:17670`), mTLS certs, `openshell-driver-db-credstore`, and `openshell/regex` cleanly on Ubuntu 24.04 / Linux Mint 22.3 (Kernel 7.0, Landlock, Docker 29.1.3).
- Providers v2 secretless credential injection (`openshell:resolve:env:...`), cross-host `403 credential_endpoint_mismatch`, L7 `POST` denial, and binary attribution all worked cleanly on the first run.
- `openshell policy update --add-endpoint ... --wait` and `--remove-rule ... --wait` reliably hot-reloaded `v1 -> v2 -> v3` on a single live sandbox with zero restart.
- `openshell/regex` scrubbed `sk-...` tokens in flight and recalculated `Content-Length` cleanly while emitting OCSF `FINDING:CREATE` events.

Issues hit:
1. **`install.sh` broken on `v0.1.13`:** `v0.1.13` dropped the amd64 `.deb` and standalone `openshell-driver-docker` tarball; had to pin `OPENSHELL_VERSION=v0.1.11`.
2. **`policy lint` vs gateway validation mismatch:** Offline `lint` accepted `run_as_user: ubuntu`, which the gateway rejected at `sandbox create` (*"run_as_user must be 'sandbox' or a numeric UID/GID"*).
3. **Default image missing `sandbox` user & `curl`:** `nvcr.io/nvidia/base/ubuntu:24.04` lacks a `sandbox` user and `curl`, causing `IdentityResolutionFailed` with documented policies unless a custom image is built.
4. **`openshell/regex` limited to `mode: redact` (`sk-...` in bodies only):** Custom `patterns:` are rejected by `policy lint`, and headers/query params are not inspected by the built-in regex middleware yet.
5. **OCSF JSON split across log streams:** `openshell logs <sb> --source sandbox` emits OCSF shorthand text, while full `OCSF-JSON` v1.8.0 records only appear on the supervisor container's `docker logs` stderr (`--source gateway` has neither). A `--format ocsf-json` flag on `openshell logs` would make SIEM/UI integration much cleaner.
