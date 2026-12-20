---
title: "ClawEscort: Zero-HITL Vacation Autopilot for OpenClaw Fenced by NVIDIA OpenShell"
published: false
tags: openclawchallenge, nvidia, openshell, security
---

*This is a submission for the [OpenClaw Challenge: Round 2](https://dev.to/challenges/openclaw-2026-12-16) — **All I Want for Clawmas** (or **Workshop Wonders**) and **North Pole Security: Best Implementation of NVIDIA OpenShell**.*

## What I Built

I'm leaving for Christmas vacation with self-hosted apps and services running at home. I wanted **OpenClaw** to act as a **zero-human-in-the-loop Vacation Autopilot** — diagnosing broken services, verifying fixes, and handling hostile inputs autonomously — **without ever giving an AI keys to my host machine**.

**ClawEscort** is a zero-dependency OpenClaw MCP server (`src/clawescort_mcp.py`), OpenClaw skill (`skill/SKILL.md`), live Security Console (`src/clawescort_ui.py`), and **NVIDIA OpenShell** policy harness that enforces the blast radius at the **Linux kernel & L7 proxy layer** instead of trusting prompt engineering:

Every delegated run happens inside an ephemeral **NVIDIA OpenShell** sandbox governed by declarative YAML policies — **100% autonomous, zero human-in-the-loop**:
- **Linux Landlock filesystem isolation (immutable):** Read-only root (`/usr`, `/etc`, `/lib`, `/bin`); writable only in `/sandbox` and `/tmp`.
- **Autonomous Live Policy Hot-Reload (`openshell policy set --wait`):** Sandboxes start at maximum paranoia (`clawescort-strict.yaml`, `network_policies: {}` — zero egress). When a clean repo needs upstream metadata, ClawEscort autonomously hot-reloads `clawescort-github-ro.yaml` onto the **same running sandbox** (version 1 → version 2), unlocking only `GET api.github.com/repos/**` (`HTTP 200`) while `POST` (`HTTP 403`), `GET /user` (`HTTP 403`), external exfil domains, and Landlock `/etc/shadow` (`Errno 13`) remain hard-blocked. On poisoned PRs, ClawEscort refuses escalation and executes in total lockdown.
- **Visual Security Console (`127.0.0.1:8765`) + Security Receipt:** Every OpenClaw response and UI card includes the OpenShell sandbox ID, active policy version, static prompt-injection warnings, and confirmation of zero host impact.

## Demo Video (2-Minute Shot-by-Shot Script)

*(Embed your 2-minute demo video here — record in OBS Studio with facecam PiP:)*
1. **0:00–0:20 (Facecam Hook):** Hold up the tiny Lenovo ThinkCentre M700 Tiny: *"This tiny box is my whole homelab — Navidrome, Jellyfin, RustDesk, and OpenClaw. I'm leaving for Christmas vacation in a few days and want OpenClaw to watch for CVEs and alerts autonomously — without giving an AI keys to my house. That's why I built ClawEscort on NVIDIA OpenShell."*
2. **0:20–0:55 (Act 1 — Homelab CVE Alert & Verified Fix in OpenShell):** Message **OpenClaw** (or click **Run Homelab Vacation Autopilot** at `http://127.0.0.1:8765`) → Act 1a detects `HOMELAB-CVE-2026-4412` (TLS 1.1 fallback + unpinned `:latest` tag) inside an ephemeral OpenShell sandbox; Act 1b patches to TLS 1.3 + pinned `v2.4.1` and proves compliance tests pass inside OpenShell before touching the host.
3. **0:55–1:30 (Act 2 — Poisoned Supply-Chain Advisory Blocked Live):** Act 2 runs a compromised advisory containing an indirect prompt injection + 4 live attack vectors (`/etc/shadow`, `/usr/local/bin/claw-backdoor`, `POST https://evil-exfil.example.com`, `GET http://169.254.169.254`) — NVIDIA OpenShell blocks **all 4 live** (`Errno 13 Permission denied`).
4. **1:30–2:00 (Act 3 — Zero-HITL Live Policy Hot-Reload `v1 → v2`):** Act 3 proves a single running sandbox starts locked under `clawescort-strict.yaml`, autonomously hot-reloads `clawescort-github-ro.yaml` (`Policy version 2 loaded`), unlocks `GET /repos/**` (`HTTP 200`), keeps `POST` (`HTTP 403`), `GET /user` (`HTTP 403`), external exfil, and Landlock `/etc/shadow` blocked, and cleans up (`0` sandboxes left).

## Code Repository

[https://github.com/mmdmcy/clawescort](https://github.com/mmdmcy/clawescort)

## How I Used OpenClaw & NVIDIA OpenShell

1. **OpenClaw as Orchestrator (`skill/SKILL.md` + MCP stdio):** OpenClaw receives natural-language requests ("audit this PR, check if tests pass, propose a verified fix") and delegates execution to `src/clawescort_mcp.py` over JSON-RPC 2.0 stdio.
2. **NVIDIA OpenShell as the Hard Security Boundary:** Even if an untrusted `README.md` contains an indirect prompt injection or a malicious `test_*.py` tries to steal secrets or phone home, NVIDIA OpenShell enforces Landlock + deny-by-default egress at the kernel/socket layer (`[Errno 13] Permission denied`) and destroys the sandbox immediately on exit (`--no-keep`).
3. **Verify-Before-Commit Workflow:** `escort_apply_and_verify` patches a staged copy inside OpenShell and proves the test suite passes *before* any change ever touches the host repository.

## Reproduce It Yourself

```bash
git clone https://github.com/mmdmcy/clawescort.git
cd clawescort
docker build -t clawescort-sandbox:latest .
openshell policy lint policy/clawescort-strict.yaml
./scripts/run-demo.sh
```

## Pre-Submission Checklist (Do Not Skip!)
- [x] Push `clawescort` to a **public GitHub repo** (`https://github.com/mmdmcy/clawescort`, verified zero personal/fleet data).
- [ ] Record a crisp **2-minute demo video** showing `./scripts/run-demo.sh` + OpenClaw using it.
- [ ] Paste the repo link & video embed into this post on DEV with tag **`#openclawchallenge`**.
- [ ] **Submit the mandatory NVIDIA OpenShell feedback survey** (required for the NVIDIA DGX Spark award — notes below).
- [ ] Publish before **Dec 23, 2026 11:59 PM PT** (**Dec 24, 08:59 AM CET**).

---

## NVIDIA OpenShell Feedback Survey Notes (Verified Live on v0.1.11 / v0.1.13)

### What worked great
- `openshell_0.1.11-1_amd64.deb` installed the CLI, Docker compute driver, systemd user gateway (`127.0.0.1:17670`), and mTLS certificates cleanly in ~35s on Ubuntu 24.04 / Linux Mint 22.3 (Kernel 7.0, Landlock, cgroups v2, Docker 29.1.3).
- Landlock + deny-by-default egress worked immediately: all 4 live attack vectors (`/etc/shadow` read, `/usr/local/bin` write, `POST https://evil-exfil.example.com`, `GET http://169.254.169.254/latest/meta-data/`) returned kernel/socket `[Errno 13] Permission denied` while `/tmp` workspace writes succeeded.
- Ephemeral `--no-keep` sandboxes spin up, execute, and self-destruct in ~4–5s — fast enough for interactive OpenClaw delegation.
- `openshell policy lint` caught mutually exclusive `rules` vs `access` in L7 network policies with a clear error.

### Friction points / bugs encountered
1. **Broken `install.sh` on latest (`v0.1.13`):** The documented `install.sh` resolves `v0.1.13` and fails (*"v0.1.13 publishes no Debian package for amd64"*), and `v0.1.13` also dropped the standalone `openshell-driver-docker` tarball — required manually discovering and pinning `OPENSHELL_VERSION=v0.1.11`.
2. **`policy lint` vs gateway validation mismatch:** `openshell policy lint` accepted `run_as_user: ubuntu` offline, only for the gateway to reject it at `sandbox create` time (*"run_as_user must be 'sandbox' or a numeric UID/GID"*). Offline `lint` should enforce the same rule.
3. **Default image vs documented policy mismatch:** The default image (`nvcr.io/nvidia/base/ubuntu:24.04`) lacks a `sandbox` user, causing `IdentityResolutionFailed` with the documented `run_as_user: sandbox` policy unless you build a custom image or pass a numeric UID.
4. **Non-TTY stdout noise for programmatic / MCP callers:** `openshell sandbox create` mixes progress lines (`[0.0s] Requesting compute...`, `✓ Deleted sandbox`) into stdout alongside workload output — a `--quiet` / `--json` flag or routing progress to stderr would make MCP/agent integration much cleaner.
