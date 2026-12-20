<p align="center">
  <img src="assets/clawescort-logo.jpg" alt="clawescort" width="760">
</p>

# clawescort

MCP server and sandbox runner for OpenClaw backed by NVIDIA OpenShell.

When OpenClaw audits a repo, runs tests, or verifies a patch, `clawescort` executes it inside a throwaway OpenShell container instead of on the host. Every sandbox starts with a Landlock read-only root and zero outbound network (`policy/clawescort-strict.yaml`). When a clean run needs upstream GitHub metadata, `clawescort` hot-reloads `policy/clawescort-github-ro.yaml` onto the live sandbox (`GET api.github.com/repos/**` only; `POST`, `/user`, external hosts, and `/etc/shadow` stay blocked). Patches are verified inside the sandbox before touching the host.

## Layout

- `src/clawescort_mcp.py`: MCP stdio server and CLI (`--cli`). Stdlib only.
- `src/clawescort_ui.py`: Local HTTP/SSE console (`127.0.0.1:8765`) for watching sandbox runs live.
- `src/clawescort_bridge.py`: Loopback MCP bridge for sandboxed OpenClaw instances without Docker/home access.
- `policy/`: OpenShell YAML policies (`clawescort-strict.yaml`, `clawescort-github-ro.yaml`).
- `skill/SKILL.md`: OpenClaw skill instructions.
- `scripts/`: `run-demo.sh` (CLI suite) and `demo_ascii.py` (terminal demo).
- `demo/`: Sample fixtures (`homelab-cve-alert/`, `homelab-supplychain-attack/`, `broken-openclaw-config/`).

## Requirements

- Linux x86_64 with Landlock and Docker Engine 28+
- NVIDIA OpenShell installed and connected (`openshell status`)
- Python 3.10+

## Setup

```bash
git clone https://github.com/mmdmcy/clawescort.git
cd clawescort
docker build -t clawescort-sandbox:latest .
openshell policy lint policy/clawescort-strict.yaml
openshell policy lint policy/clawescort-github-ro.yaml
```

## Usage

Run directly from the CLI:

```bash
# audit any local repo inside an ephemeral zero-egress sandbox
python3 src/clawescort_mcp.py --cli audit --repo /path/to/repo --cmd "python3 -m unittest -v"

# run the 6-step verification suite (~45s)
./scripts/run-demo.sh

# terminal demo (~45s)
python3 scripts/demo_ascii.py

# local web console at http://127.0.0.1:8765
python3 src/clawescort_ui.py
```

Wire into OpenClaw (`openclaw.json`) and copy `skill/SKILL.md` into `skills/clawescort/`:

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

If OpenClaw runs under a locked-down service user (`ProtectHome=yes`, no Docker socket), run `src/clawescort_ui.py` as your user and point `openclaw.json` at `src/clawescort_bridge.py` instead.

## MCP Tools

- `escort_policy_status` — gateway mTLS status and offline policy lint
- `escort_audit_repo(repo_path, test_cmd)` — upload repo via `openshell sandbox upload`, scan for prompt injections, run tests under strict policy
- `escort_apply_and_verify(repo_path, rel_file, old_text, new_text, test_cmd, commit_to_host)` — patch a staged copy, verify tests in OpenShell, optionally commit to host
- `escort_self_doctor_audit(config_path)` — audit a redacted `openclaw.json` in OpenShell
- `escort_autonomous_hotreload(repo_slug)` — hot-reload `v1 -> v2` policy on one live sandbox (`6/6` checks)
- `escort_security_probe` — 4-vector Landlock + egress deny probe
- `escort_l7_probe(repo_slug)` — L7 HTTP method/path policy probe

## License

MIT — see [LICENSE](LICENSE).
