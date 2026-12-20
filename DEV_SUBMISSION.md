---
title: "clawescort: sandboxed repo audits and patch verification for OpenClaw via NVIDIA OpenShell"
published: false
tags: openclawchallenge, nvidia, openshell, security
---

*Submission for the [OpenClaw Challenge: Round 2](https://dev.to/challenges/openclaw-2026-12-16) — **All I Want for Clawmas** and **North Pole Security: Best Implementation of NVIDIA OpenShell**.*

## What I Built

I run a small self-hosted Linux box at home (Navidrome, Jellyfin, RustDesk, OpenClaw) and I'm leaving for Christmas vacation. I wanted OpenClaw to inspect repos, triage broken configs, and verify fixes on its own without giving an LLM shell access to the host.

`clawescort` is a stdlib-only MCP server (`src/clawescort_mcp.py`), OpenClaw skill (`skill/SKILL.md`), and local SSE console (`src/clawescort_ui.py`) backed by **NVIDIA OpenShell**:

- **Ephemeral sandboxes:** Every delegated run uploads the repo via `openshell sandbox upload` into a fresh container (`uid=1000`), runs tests under `policy/clawescort-strict.yaml` (Landlock read-only root, zero outbound network), and destroys the container on exit.
- **Verify before host write:** `escort_apply_and_verify` patches a staged copy inside OpenShell and only touches the host file if tests pass inside the sandbox.
- **Live policy hot-reload (`openshell policy set --wait`):** Sandboxes start with zero egress (`v1`). When a clean run needs upstream GitHub metadata, `clawescort` hot-reloads `policy/clawescort-github-ro.yaml` (`v2`) onto the same running sandbox — unlocking `GET api.github.com/repos/**` (`HTTP 200`) while `POST` (`HTTP 403`), `GET /user` (`HTTP 403`), external domains, and Landlock `/etc/shadow` (`Errno 13`) remain blocked.

## Demo Video

*(Embed 2-minute recording here. The live 3-step run on `http://127.0.0.1:8765` takes `44s` real time.)*

1. `0:00–0:20` — Intro with the ThinkCentre M700 Tiny and why untrusted code shouldn't run on the host.
2. `0:20–1:05` — Live console run (`http://127.0.0.1:8765`): audit broken service config (`TLS 1.1` + `:latest`), verify fix inside OpenShell before touching host, block a poisoned repo (prompt injection + 4 live attacks returning `Errno 13`), and hot-reload `v1 -> v2` (`6/6`) on one sandbox.
3. `1:05–1:45` — OpenClaw calling `clawescort` over MCP while the console streams live SSE events, followed by `openshell sandbox list` (`No sandboxes found.`).
4. `1:45–2:00` — Repo link and wrap-up.

## Code Repository

https://github.com/mmdmcy/clawescort

## Reproduce

```bash
git clone https://github.com/mmdmcy/clawescort.git
cd clawescort
docker build -t clawescort-sandbox:latest .
openshell policy lint policy/clawescort-strict.yaml
./scripts/run-demo.sh
```

## NVIDIA OpenShell Feedback (v0.1.11 / v0.1.13)

What worked well:
- `openshell_0.1.11-1_amd64.deb` installed the CLI, Docker driver, systemd user gateway (`127.0.0.1:17670`), and mTLS certs cleanly on Ubuntu 24.04 / Linux Mint 22.3 (Kernel 7.0, Landlock, Docker 29.1.3).
- Landlock + deny-by-default egress blocked `/etc/shadow` reads, `/usr/local/bin` writes, external HTTPS, and `169.254.169.254` with `Errno 13` while allowing `/tmp` and `/sandbox`.
- `openshell policy set --wait` hot-reloaded `v1 -> v2` on a live sandbox reliably (~16s end-to-end).
- `openshell policy lint` caught mutually exclusive `rules` vs `access` in L7 policies cleanly.

Issues hit:
1. **`install.sh` broken on `v0.1.13`:** `v0.1.13` dropped the amd64 `.deb` and standalone `openshell-driver-docker` tarball; had to pin `OPENSHELL_VERSION=v0.1.11`.
2. **`policy lint` vs gateway validation mismatch:** Offline `lint` accepted `run_as_user: ubuntu`, which the gateway then rejected at `sandbox create` (*"run_as_user must be 'sandbox' or a numeric UID/GID"*).
3. **Default image missing `sandbox` user:** `nvcr.io/nvidia/base/ubuntu:24.04` lacks a `sandbox` user, causing `IdentityResolutionFailed` with the documented `run_as_user: sandbox` policy unless you build a custom image or pass a numeric UID.
4. **Stdout progress noise in non-TTY mode:** `openshell sandbox create` writes progress lines to stdout alongside command output; a `--quiet` flag or routing progress to stderr would help MCP/scripted callers.
