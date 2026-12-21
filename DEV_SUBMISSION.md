---
title: "clawescort: Homelab Caretaker for OpenClaw backed by NVIDIA OpenShell"
published: false
tags: openclawchallenge, nvidia, openshell, security
---

*Submission for the [OpenClaw Challenge: Round 2](https://dev.to/challenges/openclaw-2026-12-16) — Main Track: **Workshop Wonders**, Bonus: **North Pole Security — NVIDIA OpenShell**.*

## What I Built

`clawescort` is a Homelab Caretaker MCP server (`src/clawescort_mcp.py`) and OpenClaw skill (`skill/SKILL.md`) that combines read-only Linux/homelab health visibility with **NVIDIA OpenShell** (`v0.1.11`) per-task isolation.

Homelab triage is a real daily workflow where an autonomous agent handles untrusted data: service logs, CVE advisories, unpinned CI workflows, third-party repositories, and arbitrary diagnostic commands. Running that work directly on the host exposes SSH keys, `/etc/shadow`, environment secrets, and local services to prompt injection or bad commands.

Unlike **NemoClaw**, which wraps the entire OpenClaw process inside one long-lived sandbox, `clawescort` keeps an existing OpenClaw setup intact and spawns a throwaway OpenShell sandbox for each untrusted task, deleting it on exit.

### Architecture

- **Pluggable read-only health provider (`src/homelab_provider.py`):** Ships with a built-in zero-dependency `linux` provider (systemd units, disk usage, load average, Docker containers, pending `apt` updates) and an optional `lmice` fleet adapter when installed. Always strips SSH `user@ip` targets, private/CGNAT IPs, and `/home/<user>` paths, with an explicit `anonymize=true` privacy mode for screen sharing and demos.
- **Quarantined alert and CVE triage (`src/homelab_triage.py`):** Uploads the selected alert into an ephemeral OpenShell sandbox under Landlock LSM and strict zero-egress (`v1`). When CVE IDs are present, OpenShell hot-reloads a single binary-attributed read-only endpoint (`v2`, `api.osv.dev`) via `openshell policy update --wait`, fetches advisory metadata, and revokes back to zero-egress (`v3`) via `--remove-rule --wait` on the same container. Proposed remediation commands are checked against destructive patterns before returning to OpenClaw.
- **5-layer Naughty Elf Gauntlet (`homelab_naughty_elf_gauntlet`):** Exercises all five NVIDIA OpenShell `v0.1.11` layers in one run:
  1. **Landlock LSM + zero-egress:** `/etc/shadow` and `/usr/local/bin` return `Errno 13`; outbound connections fail closed.
  2. **Secretless credential injection (Providers v2 / `openshell-driver-db-credstore`):** Real tokens stay in the gateway. Inside the sandbox, `$ESCORT_API_TOKEN` holds only `openshell:resolve:env:...`. Authorized requests receive the real Bearer token out-of-band (`HTTP 200`); replaying the placeholder to another allowed host returns `403 credential_endpoint_mismatch`; `POST` returns `403 policy_denied`; calling the same URL from `python3` instead of `/usr/bin/curl` fails with `Errno 13` (binary attribution).
  3. **In-flight L7 DLP (`openshell/regex`):** Supervisor middleware (`mode: redact`, `on_error: fail_closed`) scrubs leaked `sk-...` tokens out of allowed outbound HTTP bodies to `[REDACTED]` and emits an OCSF `FINDING:CREATE` event.
  4. **Zero-restart JIT policy hot-reload + auto-revoke (`v1 -> v2 -> v3`):** Strict zero-egress (`v1`) -> hot-reloaded read-only endpoint (`v2`) -> revoked zero-egress (`v3`) on one live container.
  5. **OCSF security telemetry:** `[OCSF]` deny and DLP lines from `openshell logs <sb> --source sandbox` stream into the local SSE console (`127.0.0.1:8765`).
- **Native OpenClaw widgets (`src/homelab_widget.py`):** Every Caretaker tool returns `widget_code` that OpenClaw pins directly via `show_widget`, letting users check homelab health in privacy mode, click `Triage` on an alert, or run the gauntlet without typing tool names or flags.

## Demo Video

*(Embed 90–120s recording here.)*

1. `0:00–0:20` — **OpenClaw Caretaker widget (privacy mode):** Ask OpenClaw `"How is my homelab doing in privacy mode?"`. OpenClaw calls `homelab_status(anonymize=true)` and pins the Caretaker widget with hostnames, usernames, and private IPs stripped.
2. `0:20–0:55` — **Quarantined CVE triage (`v1 -> v2 -> v3`):** Click `Triage` on a CVE alert. OpenShell starts a zero-egress Landlock sandbox (`v1`, `/etc/shadow` and outbound egress blocked), hot-reloads read-only `api.osv.dev` (`v2`) to fetch the advisory, revokes back to zero-egress (`v3`), and returns a verified non-destructive fix check.
3. `0:55–1:35` — **5-layer Naughty Elf Gauntlet:** Ask OpenClaw `"Run the Naughty Elf gauntlet"`. Show Landlock `Errno 13`, Providers v2 secretless credential injection (`403 credential_endpoint_mismatch`, L7 `POST` deny, binary attribution), `openshell/regex` scrubbing `sk-...` to `[REDACTED]` with OCSF `FINDING:CREATE`, and `v1 -> v2 -> v3` auto-revoke.
4. `1:35–1:50` — **Clean teardown:** Run `openshell sandbox list` and `openshell provider list` to verify zero leftover sandboxes or providers; show the repository link.

## Code Repository

https://github.com/mmdmcy/clawescort

## Reproduce

Runs on any Linux x86_64 host with Landlock, Docker Engine 28+, Python 3.10+, and NVIDIA OpenShell `v0.1.11` (no `lmice` required):

```bash
OPENSHELL_VERSION=v0.1.11 curl -LsSf https://raw.githubusercontent.com/NVIDIA/OpenShell/main/install.sh | sh
git clone https://github.com/mmdmcy/clawescort.git
cd clawescort
docker build -t clawescort-sandbox:latest .
python3 -m unittest discover -s tests -v

CLAWESCORT_PROVIDER=linux python3 src/clawescort_mcp.py --cli homelab-status --anonymize
CLAWESCORT_PROVIDER=linux python3 src/clawescort_mcp.py --cli homelab-triage --anonymize
CLAWESCORT_PROVIDER=linux python3 src/clawescort_mcp.py --cli gauntlet
```

## NVIDIA OpenShell Feedback (v0.1.11 / v0.1.13)

What worked well:
- `openshell_0.1.11-1_amd64.deb` installed the CLI, Docker driver, systemd user gateway (`127.0.0.1:17670`), mTLS certificates, `openshell-driver-db-credstore`, and `openshell/regex` cleanly on Ubuntu 24.04 / Linux Mint 22.3 (Kernel 7.0, Landlock, Docker 29.1.3).
- Providers v2 secretless credential injection (`openshell:resolve:env:...`), cross-host `403 credential_endpoint_mismatch`, L7 `POST` denial, and binary attribution worked on the first run.
- `openshell policy update --add-endpoint ... --wait` and `--remove-rule ... --wait` hot-reloaded `v1 -> v2 -> v3` on a live sandbox with zero restart.
- `openshell/regex` scrubbed `sk-...` tokens in flight, recalculated `Content-Length`, and emitted OCSF `FINDING:CREATE` events.

Issues hit:
1. **`install.sh` broken on `v0.1.13`:** `v0.1.13` dropped the amd64 `.deb` package and standalone `openshell-driver-docker` tarball; installations had to pin `OPENSHELL_VERSION=v0.1.11`.
2. **`policy lint` vs. gateway validation mismatch:** Offline `openshell policy lint` accepted `run_as_user: ubuntu`, which the gateway rejected at `sandbox create` (*"run_as_user must be 'sandbox' or a numeric UID/GID"*).
3. **Default base image missing `sandbox` user and `curl`:** `nvcr.io/nvidia/base/ubuntu:24.04` lacks a `sandbox` user and `curl`, causing `IdentityResolutionFailed` with documented policies unless a custom image is built.
4. **`openshell/regex` limited to `mode: redact` (`sk-...` in bodies only):** Custom `patterns:` are rejected by `policy lint`, and headers and query parameters are not inspected by the built-in regex middleware.
5. **OCSF JSON split across log streams:** `openshell logs <sb> --source sandbox` emits OCSF shorthand text, while full `OCSF-JSON` v1.8.0 records only appear on the supervisor container's `docker logs` stderr (`--source gateway` has neither). A `--format ocsf-json` flag on `openshell logs` would simplify SIEM and UI consumers.
