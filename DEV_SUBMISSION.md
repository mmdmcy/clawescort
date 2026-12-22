---
title: "clawescort: Homelab & Linux Ops Caretaker for OpenClaw backed by NVIDIA OpenShell"
published: false
tags: openclawchallenge, nvidia, openshell, security
---

*This is a submission for the [OpenClaw Challenge: Round 2](https://dev.to/challenges/openclaw-2026-12-16).*

## What it does

`clawescort` is a Homelab & Linux Ops Caretaker MCP server (`src/clawescort_mcp.py`), OpenClaw skill (`skill/SKILL.md`), and local security console (`src/clawescort_ui.py`) backed by **NVIDIA OpenShell** (`v0.1.11`).

Daily Linux and homelab operations require an autonomous agent to handle untrusted data: failing service logs, CVE advisories, unpinned GitHub Actions workflows, third-party repositories, and arbitrary diagnostic commands. Running those steps directly on the host exposes SSH keys, `/etc/shadow`, environment secrets, and local services to prompt injection or destructive commands.

Unlike **NemoClaw**, which wraps the entire OpenClaw process inside one long-lived sandbox, `clawescort` keeps an existing OpenClaw installation intact and spawns a fresh throwaway OpenShell sandbox per untrusted task, deleting it on exit.

## How it works

OpenClaw drives the workflow through `skill/SKILL.md` and 14 MCP tools (stdlib-only Python 3.10+, zero third-party Python dependencies):

1. **Pluggable read-only health provider (`src/homelab_provider.py`):** Ships with a built-in zero-dependency `linux` provider (failed systemd units, disk usage, load average, unhealthy Docker containers, upgradable `apt` packages) and an optional `lmice` fleet adapter when installed. Always strips SSH `user@ip` targets, URL credentials, private IPs, and user home paths, with an explicit `anonymize=true` privacy mode for screen sharing and demos.
2. **Quarantined alert and CVE triage (`src/homelab_triage.py`):** Uploads the selected alert into an ephemeral OpenShell sandbox under Landlock LSM (`/etc/shadow`, `/usr/local/bin`, and `/home/sandbox` blocked with `Errno 13`) and strict zero-egress (`v1`). When CVE IDs are present (or `--allow-host` is set), OpenShell hot-reloads a single binary-attributed read-only endpoint (`v2`, `api.osv.dev` via `openshell policy update --wait`), parses advisory summary and fixed version inside the sandbox, and revokes back to zero-egress (`v3` via `--remove-rule --wait`) on the same container. Proposed remediation commands are checked against destructive patterns before returning to OpenClaw.
3. **5-layer Naughty Elf Gauntlet (`homelab_naughty_elf_gauntlet`):** Exercises all five OpenShell enforcement layers live in one pass:
   - **Landlock LSM:** Read-only root and non-`/sandbox` paths return `Errno 13`.
   - **Providers v2 (`openshell-driver-db-credstore`):** Real tokens stay in the gateway; the sandbox sees only `openshell:resolve:env:...`, authorized requests receive the real Bearer token out-of-band (`HTTP 200`), cross-host replay returns `403 credential_endpoint_mismatch`, and `python3` binary spoofing fails with `Errno 13`.
   - **In-flight L7 DLP (`openshell/regex`):** Supervisor middleware (`mode: redact`, `on_error: fail_closed`) scrubs leaked `sk-...` tokens out of allowed outbound HTTP bodies to `[REDACTED]` and emits an OCSF `FINDING:CREATE` event.
   - **L7 HTTP policy:** Enforces read-only `GET` while blocking `POST` mutations with `403 policy_denied`.
   - **Zero-restart JIT hot-reload + auto-revoke (`v1 -> v2 -> v3`):** Strict zero-egress (`v1`) -> hot-reloaded read-only endpoint (`v2`) -> revoked zero-egress (`v3`) on one live container with zero restart.
4. **Native OpenClaw widgets (`src/homelab_widget.py`):** Caretaker tools return self-contained `widget_code` that OpenClaw pins directly via `show_widget`, letting users inspect health in privacy mode, click `Triage` on an alert, or run the gauntlet without typing tool names or flags.
5. **Local loopback console (`src/clawescort_ui.py`):** Optional `127.0.0.1:8765` SSE dashboard (Privacy Mode ON by default, CSRF-protected) that displays live sandbox runs and post-run `[OCSF]` telemetry.

### OpenClaw wiring

Wire `src/clawescort_mcp.py` into `~/.openclaw/openclaw.json` and copy `skill/SKILL.md` into your OpenClaw skills directory (`~/.openclaw/skills/clawescort/SKILL.md`):

```json
{
  "mcp": {
    "servers": {
      "clawescort": {
        "command": "python3",
        "args": ["/path/to/clawescort/src/clawescort_mcp.py"],
        "transport": "stdio",
        "enabled": true
      }
    }
  }
}
```

If OpenClaw runs under a restricted service account (`ProtectHome=yes`, no Docker socket), run `src/clawescort_ui.py` as your user and point `openclaw.json` at `src/clawescort_bridge.py` instead.

## Demo

*(Embed 90–120s privacy-mode recording here.)*

1. `0:00–0:20` — **OpenClaw Caretaker widget (privacy mode):** Ask OpenClaw `"How is my homelab doing in privacy mode?"`. OpenClaw calls `homelab_status(anonymize=true)` and pins the Caretaker widget with hostnames, usernames, and private IPs stripped.
2. `0:20–0:55` — **Quarantined CVE triage (`v1 -> v2 -> v3`):** Click `Triage` on a CVE alert. OpenShell starts a zero-egress Landlock sandbox (`v1`, `/etc/shadow` and `/home/sandbox` blocked), hot-reloads read-only `api.osv.dev` (`v2`) to fetch the advisory and fixed version, revokes back to zero-egress (`v3`), and returns a verified non-destructive fix check.
3. `0:55–1:35` — **5-layer Naughty Elf Gauntlet:** Ask OpenClaw `"Run the Naughty Elf gauntlet"`. Show Landlock `Errno 13`, Providers v2 secretless credential injection (`403 credential_endpoint_mismatch`, L7 `POST` deny, binary attribution), `openshell/regex` scrubbing `sk-...` to `[REDACTED]` with OCSF `FINDING:CREATE`, and `v1 -> v2 -> v3` auto-revoke.
4. `1:35–1:50` — **Clean teardown:** Run `openshell sandbox list`, `openshell provider list`, and `openshell profile list` to verify zero leftover resources.

## Track

**Workshop Wonders** — `clawescort` tackles a real daily operations and SRE workflow: triaging failing services, CVEs, unpinned CI workflows, and untrusted repositories through OpenClaw without exposing the operator's host or secrets. Every untrusted step runs in a disposable OpenShell sandbox and returns an interactive OpenClaw widget with a verified remediation command.

## North Pole Security: NVIDIA OpenShell Award

This submission enters the **North Pole Security: Best Implementation of NVIDIA OpenShell** award. OpenShell is the core enforcement engine for every triage, command execution, repository audit, and 5-layer gauntlet run—combining Landlock LSM, Providers v2 secretless credentials, `openshell/regex` in-flight DLP, L7 HTTP method/path rules, zero-restart `v1 -> v2 -> v3` auto-revoke, and OCSF telemetry.

### OpenShell feedback

Submitted via the [NVIDIA OpenShell feedback survey](https://dev.to/survey/openshell-feedback-survey-9c7dbf60).

What worked well:
- `openshell_0.1.11-1_amd64.deb` installed the CLI, Docker driver, systemd user gateway (`127.0.0.1:17670`), mTLS certificates, `openshell-driver-db-credstore`, and `openshell/regex` cleanly on Ubuntu 24.04 / Linux Mint 22.3 (Kernel 7.0, Landlock, Docker 29.1.3).
- Providers v2 secretless credential injection (`openshell:resolve:env:...`), cross-host `403 credential_endpoint_mismatch`, L7 `POST` denial, and binary attribution worked on the first run.
- `openshell policy update --add-endpoint ... --wait` and `--remove-rule ... --wait` hot-reloaded `v1 -> v2 -> v3` on a live sandbox with zero restart.
- `openshell/regex` scrubbed `sk-...` tokens in flight, recalculated `Content-Length`, and emitted OCSF `FINDING:CREATE` events.

Where we encountered friction and what to improve:
1. **`install.sh` broken on `v0.1.13`:** `v0.1.13` dropped the amd64 `.deb` package and standalone `openshell-driver-docker` tarball; installations had to pin `OPENSHELL_VERSION=v0.1.11`.
2. **`policy lint` vs. gateway validation mismatch:** Offline `openshell policy lint` accepted `run_as_user: ubuntu`, which the gateway rejected at `sandbox create` (*"run_as_user must be 'sandbox' or a numeric UID/GID"*).
3. **Default base image missing `sandbox` user and `curl`:** `nvcr.io/nvidia/base/ubuntu:24.04` lacks a `sandbox` user and `curl`, causing `IdentityResolutionFailed` with documented policies unless a custom image is built.
4. **`openshell/regex` limited to `mode: redact` (`sk-...` in bodies only):** Custom `patterns:` are rejected by `policy lint`, and headers and query parameters are not inspected by the built-in regex middleware.
5. **OCSF JSON split across log streams:** `openshell logs <sb> --source sandbox` emits OCSF shorthand text, while full `OCSF-JSON` v1.8.0 records only appear on the supervisor container's `docker logs` stderr (`--source gateway` has neither). A `--format ocsf-json` flag on `openshell logs` would simplify SIEM and UI consumers.

## Setup

Repository: https://github.com/mmdmcy/clawescort

Runs on any Linux x86_64 host with Landlock, Docker Engine 28+, Python 3.10+, and NVIDIA OpenShell `v0.1.11` (no `lmice` required):

```bash
curl -LsSf https://raw.githubusercontent.com/NVIDIA/OpenShell/main/install.sh | OPENSHELL_VERSION=v0.1.11 sh
openshell status
git clone https://github.com/mmdmcy/clawescort.git
cd clawescort
docker build -t clawescort-sandbox:latest .
python3 -m unittest discover -s tests -v

CLAWESCORT_PROVIDER=linux python3 src/clawescort_mcp.py --cli homelab-status --anonymize
CLAWESCORT_PROVIDER=linux python3 src/clawescort_mcp.py --cli homelab-triage --anonymize
python3 src/clawescort_mcp.py --cli run --cmd "cat /etc/shadow || id"
CLAWESCORT_PROVIDER=linux python3 src/clawescort_mcp.py --cli gauntlet
```

## Agent Session

*(Optional: embed curated public OpenClaw session transcript before publishing.)*

## Disclosures

- **Model provider:** OpenClaw works with any configured model provider (local or hosted); no paid service or API key is required by `clawescort` itself.
- **Pre-existing & third-party software:** Built on [OpenClaw](https://openclaw.ai/) and [NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell) (`v0.1.11`). Includes an optional read-only adapter for a pre-existing fleet CLI (`lmice`), while shipping a standalone built-in `linux` provider so anyone can reproduce everything with zero external dependencies.
- **Public test endpoints:** Live JIT / secretless / DLP proofs query public echo and advisory endpoints (`api.osv.dev`, `httpbin.org`, `postman-echo.com`, `api.github.com`) with synthetic test tokens only; no real secrets or personal data are used or transmitted.
