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
- Local `main` holds the Homelab Caretaker + 5-Layer Naughty Elf Gauntlet build (`31/31` tests passing, live OpenClaw + Brave + QAunxi + 4-POV judge QA verified); prior v1 sandbox proof is tagged locally at `archive-v1-escort` (`5aa8990`, current `origin/main`).
- Kept local until the owner approves pushing to `origin/main`.
- Remaining steps for OpenClaw Challenge: Round 2 (deadline Dec 23, 2026 11:59 PM PT — see `DEV_SUBMISSION.md`):
  1. Owner tries live OpenClaw flows and approves `git push origin main`.
  2. Record 90–120s demo video in privacy mode (outline in `DEV_SUBMISSION.md`).
  3. Publish DEV.to post (`#openclawchallenge`, **Workshop Wonders** + **North Pole Security**) and submit the mandatory NVIDIA OpenShell feedback survey.
