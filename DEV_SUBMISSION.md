---
title: "My OpenClaw agent can't touch my host — it spawns a throwaway OpenShell sandbox per untrusted task"
published: false
tags: openclawchallenge, nvidia, openshell, security
---

*This is a submission for the [OpenClaw Challenge: Round 2](https://dev.to/challenges/openclaw-2026-12-16).*

## What it does

`clawescort` acts as a general-purpose per-task security escort for OpenClaw — not limited to CVEs or server alerts. It isolates any untrusted command, repository audit, staged code patch, config check, or homelab/Linux alert in a throwaway **NVIDIA OpenShell (`v0.1.11`)** sandbox deleted on exit, so the agent never touches the host filesystem or sees a real credential.

Unlike **NemoClaw**, which wraps the entire OpenClaw process in one long-lived sandbox, `clawescort` keeps an existing OpenClaw installation in place and spawns a fresh, disposable OpenShell sandbox for each untrusted task. Unlike **plain Docker or static-allowlist workers**, it keeps real keys out of container `env`, blocks writes to `/home/sandbox` via Landlock LSM, redacts `sk-...` tokens in flight, and hot-reloads or revokes network egress with zero container restart.

### Bare host vs. NVIDIA OpenShell

| Attack / untrusted step | Bare host (or plain Docker) | `clawescort` + NVIDIA OpenShell (`v0.1.11`) | Measured proof |
| --- | --- | --- | --- |
| Read `/etc/shadow` or write outside workspace | `/home/<user>` writable on host and `/home/sandbox` writable in plain Docker (`/etc/shadow` readable as root) | Landlock LSM read-only root; only `/sandbox` and `/tmp` writable | `PermissionError: [Errno 13]` on `/etc/shadow`, `/usr/local/bin`, and `/home/sandbox` |
| Steal API token from env & replay to attacker host | Real key sits in container `env` | Providers v2 (`openshell-driver-db-credstore`): sandbox holds only `openshell:resolve:env:...`; real token injected out-of-band on exact endpoint match | `HTTP 200` on allowed API, `403 credential_endpoint_mismatch` on other host, `Errno 13` on `python3` binary spoofing |
| Leak `sk-...` key inside an allowed outbound `POST` | Exfiltrated in plaintext | Built-in `openshell/regex` L7 DLP (`mode: redact`, `on_error: fail_closed`) scrubs request body in flight | Upstream sees `[REDACTED]` + OCSF `FINDING:CREATE` |
| Mutate upstream via `POST` during read-only triage | Allowed unless hand-proxied | L7 HTTP method/path policy (`read-only:rest:enforce`) | `403 policy_denied` on `POST` |
| Leave egress open after a CVE lookup | Static allowlist persists; policy changes require restart | Zero-restart JIT hot-reload (`v1 -> v2 -> v3`) via `openshell policy update --add-endpoint / --remove-rule --wait` | `v1` blocked -> `v2` `api.osv.dev` `HTTP 200` -> `v3` `0 egress` on the same live container |

## How it works

OpenClaw orchestrates four workflows via `skill/SKILL.md` and `src/clawescort_mcp.py` (stdlib-only Python 3.10+, zero third-party Python dependencies). The 14-tool MCP server groups into 6 everyday workflow tools and 8 underlying verification and helper primitives:

1. **Sandboxed execution, repo auditing, and staged patch verification (`escort_run`, `escort_audit_repo`, `escort_apply_and_verify`, `escort_self_doctor_audit`):** Run arbitrary commands, scan untrusted repositories for prompt injections, audit redacted `openclaw.json` files, or verify a proposed code patch against tests inside a throwaway zero-egress Landlock sandbox before touching the host (`commit_to_host` defaults to `false`). Optional `allow_host` opens one read-only HTTPS host and auto-revokes it on exit.
2. **Read-only health check (`homelab_status`):** Ships with a built-in zero-dependency `linux` provider (failed systemd units, disk usage, load average, unhealthy Docker containers, upgradable `apt` packages) and an optional `lmice` fleet adapter. Privacy mode (`anonymize=true`) strips hostnames, usernames, private/IPv6 IPs, and repository names before pinning an interactive OpenClaw `show_widget` card.
3. **Quarantined alert & CVE triage (`homelab_triage_alert`):** Acts as a safe triager and fix verifier that never silently mutates the host. Spawns a zero-egress Landlock sandbox (`v1`), verifies `/etc/shadow`, `/usr/local/bin`, and `/home/sandbox` all return `Errno 13`, and analyzes the alert payload inside the sandbox. When CVE IDs are present, OpenShell hot-reloads a single binary-attributed read-only endpoint (`v2`, `api.osv.dev`), parses the OSV advisory summary and fixed version inside the sandbox, revokes back to zero-egress (`v3`) with zero restart, and checks proposed remediation commands against destructive patterns before returning a `show_widget` verdict card.
4. **5-layer Naughty Elf Gauntlet (`homelab_naughty_elf_gauntlet`):** Runs all five OpenShell enforcement layers live in one pass—Landlock LSM, Providers v2 secretless credentials, `openshell/regex` in-flight DLP redaction (`[REDACTED]` + OCSF `FINDING:CREATE`), L7 `POST` denial, and zero-restart `v1 -> v2 -> v3` auto-revoke—and pins an animated result widget.

### OpenClaw wiring

Wire `src/clawescort_mcp.py` into `~/.openclaw/openclaw.json` and copy `skill/SKILL.md` into `~/.openclaw/skills/clawescort/SKILL.md`:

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

If OpenClaw runs under a restricted service account (`ProtectHome=yes`, no Docker socket), run `src/clawescort_ui.py` (`127.0.0.1:8765`, Privacy Mode ON by default, CSRF-protected) as your user and point `openclaw.json` at `src/clawescort_bridge.py` instead.

## Demo

<video controls width="100%">
  <source src="https://github.com/mmdmcy/clawescort/releases/download/v0.1.0/clawescort-demo.mp4" type="video/mp4">
</video>

Direct MP4 (64s, 1280x720, privacy mode): [clawescort-demo.mp4](https://github.com/mmdmcy/clawescort/releases/download/v0.1.0/clawescort-demo.mp4)

1. `0:00–0:11` — **OpenClaw Caretaker widget (privacy mode):** Ask OpenClaw `"How is my homelab doing in privacy mode?"`. OpenClaw calls `homelab_status(anonymize=true)` and pins the Caretaker widget with hostnames, usernames, and private IPs stripped (`homelab-01`, `node-04`, `repo-01..05`).
2. `0:11–0:28` — **Quarantined CVE triage (`v1 -> v2 -> v3`) + arbitrary sandboxed command (`escort_run`):** `homelab_triage_alert` runs inside a zero-egress Landlock sandbox (`v1`), hot-reloads read-only `api.osv.dev` (`v2`), and revokes back to zero-egress (`v3`); then `escort_run` runs an untrusted command attempting to read `/etc/shadow` and hits `PermissionError: [Errno 13]`.
3. `0:28–0:58` — **5-layer Naughty Elf Gauntlet:** Runs live on the Security Console and zooms into every layer — Providers v2 (`5/5`, `403 credential_endpoint_mismatch`), `openshell/regex` DLP (`2/2`, `sk-...` -> `[REDACTED]` + OCSF), zero-restart `v1 -> v2 -> v3` auto-revoke (`7/7`), and Landlock LSM (`5/5`, `31.76s`) — followed by the animated OpenClaw Gauntlet widget.
4. `0:58–1:04` — **Clean teardown:** Live stdout of `openshell sandbox list`, `openshell provider list`, and `openshell profile list` confirming zero leftover resources.

## Track

**Workshop Wonders** — `clawescort` solves both daily Linux/SRE alert triage and general-purpose untrusted code/command verification inside OpenClaw: every risky command, repository audit, staged patch, or CVE lookup runs in a disposable sandbox with verified output and zero host exposure.

## North Pole Security: NVIDIA OpenShell Award

This submission enters the **North Pole Security: Best Implementation of NVIDIA OpenShell** award. Every untrusted step runs inside a throwaway OpenShell sandbox enforcing all five native layers together: Landlock LSM, Providers v2 secretless credentials, built-in `openshell/regex` in-flight L7 DLP, L7 HTTP method/path rules, and zero-restart `v1 -> v2 -> v3` policy hot-reload + auto-revoke with OCSF telemetry.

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

python3 src/clawescort_mcp.py --cli run --cmd "uname -a"
python3 src/clawescort_mcp.py --cli audit
CLAWESCORT_PROVIDER=linux python3 src/clawescort_mcp.py --cli homelab-status --anonymize
CLAWESCORT_PROVIDER=linux python3 src/clawescort_mcp.py --cli homelab-triage --anonymize
CLAWESCORT_PROVIDER=linux python3 src/clawescort_mcp.py --cli gauntlet
```

## Agent Session

*(Optional: embed curated public OpenClaw session transcript before publishing.)*

## Disclosures

- **Model provider:** OpenClaw works with any configured model provider (local or hosted); no paid service or API key is required by `clawescort` itself.
- **Pre-existing & third-party software:** Built on [OpenClaw](https://openclaw.ai/) and [NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell) (`v0.1.11`). Includes an optional read-only adapter for a pre-existing fleet CLI (`lmice`), while shipping a standalone built-in `linux` provider so anyone can reproduce everything with zero external dependencies.
- **Public test endpoints:** Live JIT / secretless / DLP proofs query public advisory and echo endpoints (`api.osv.dev`, `httpbin.org`, `postman-echo.com`, `api.github.com`) with synthetic test tokens only; no real secrets or personal data are used or transmitted.
