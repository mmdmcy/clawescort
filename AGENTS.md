# clawescort

Homelab Caretaker MCP server, OpenClaw skill, and local console backed by a pluggable health provider (`linux` built-in, optional `lmice` fleet adapter) and NVIDIA OpenShell (`v0.1.11`).

## Rules
- Python 3.10+ stdlib only; zero third-party Python dependencies.
- Keep `src/clawescort_mcp.py` and `src/clawescort_bridge.py` in exact tool parity (`14` tools; `homelab_status`, `homelab_triage_alert`, `homelab_naughty_elf_gauntlet` first).
- Never commit personal names, hostnames, private IPs, or fleet data; privacy mode (`anonymize=true`) must scrub devices, usernames, backups, IPs, `.ts.net` domains, and parenthesized repo names, and propagate `anonymize=true` across every widget button.
- Pin OpenShell `v0.1.11` in docs and scripts (`v0.1.13` dropped the amd64 `.deb` / Docker driver tarball).
- Writing style: plain, dry, zero-hype, zero-emoji prose (`eiln` style). Commits: `area: Capitalised imperative`, 50 characters max, no trailing period.
- Always clean up ephemeral sandboxes, providers, and profiles (`openshell sandbox list`, `provider list`, `profile list` must be empty after runs).
- Never claim a UI or OpenClaw flow works without verifying it live (browser screenshot + real OpenClaw turn).

## Checks
```bash
python3 -m unittest discover -s tests -q
python3 -m py_compile src/*.py
openshell profile lint -f policy/clawescort-provider-profile.yaml
openshell policy lint policy/clawescort-strict.yaml
openshell policy lint policy/clawescort-crosshost.yaml
openshell policy lint policy/clawescort-dlp-regex.yaml
openshell policy lint policy/clawescort-github-ro.yaml
openshell sandbox list && openshell provider list && openshell profile list
```

## Where things stand
- `main` holds the general-purpose per-task escort, Homelab Caretaker, and 5-Layer Naughty Elf Gauntlet build (`31/31` tests passing, live OpenClaw, browser, and multi-POV judge QA verified), with `README.md` and `DEV_SUBMISSION.md` updated to cover both general-purpose untrusted tasks and homelab alert triage; prior v1 sandbox proof is tagged locally at `archive-v1-escort` (`5aa8990`).
- OpenClaw Challenge: Round 2 submission is complete:
  - Demo video (64s, 1280x720, privacy mode, zoomed & captioned) published on GitHub Release `v0.1.0`: `https://github.com/mmdmcy/clawescort/releases/download/v0.1.0/clawescort-demo.mp4`
  - DEV.to post published (`#openclawchallenge`, `#nvidia`, `#openshell`, `#security`, **Workshop Wonders** + **North Pole Security**): `https://dev.to/mmdmcy/my-openclaw-agent-cant-touch-my-host-it-spawns-a-throwaway-openshell-sandbox-per-untrusted-task-gkc`
  - Mandatory 4-question NVIDIA OpenShell feedback survey submitted (`https://dev.to/survey/openshell-feedback-survey-9c7dbf60`).
