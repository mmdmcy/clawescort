<p align="center">
  <img src="assets/clawescort-logo.jpg" alt="clawescort" width="760">
</p>

# clawescort

Secretless, just-in-time NVIDIA OpenShell sandbox runner for OpenClaw.

When OpenClaw audits an untrusted repo, tests a third-party skill, or verifies a patch, `clawescort` runs it inside a throwaway OpenShell container instead of on the host. It exercises five OpenShell `v0.1.11` layers together:

1. **Providers v2 (`openshell-driver-db-credstore`):** Real API tokens never enter the sandbox. Inside the container, env vars hold opaque placeholders (`openshell:resolve:env:...`); OpenShell injects the real token out-of-band only on an exact endpoint match and fails closed (`403 credential_endpoint_mismatch`) if sent anywhere else.
2. **In-flight L7 DLP (`openshell/regex`):** Supervisor middleware scrubs leaked `sk-...` tokens out of allowed outbound HTTP request bodies to `[REDACTED]` before they leave the sandbox.
3. **Zero-restart policy hot-reload + auto-revoke (`v1 -> v2 -> v3`):** Sandboxes start at strict zero-egress (`v1`), hot-reload a binary-attributed read-only endpoint (`v2`), and revoke back to zero-egress (`v3`) on the same live container.
4. **Landlock LSM + verify-before-host-write:** Read-only OS root (`/etc/shadow` and `/usr/local/bin` return `Errno 13`); patches only touch host files after passing inside the sandbox.
5. **OCSF security telemetry:** Streams real `[OCSF]` deny and DLP finding lines from `openshell logs <sb> --source sandbox` to the local console (`127.0.0.1:8765`).

## Layout

- `src/clawescort_mcp.py`: MCP stdio server and CLI (`--cli`). Stdlib only.
- `src/clawescort_ui.py`: Local HTTP/SSE console (`127.0.0.1:8765`) for watching sandbox runs and OCSF events live.
- `src/clawescort_bridge.py`: Loopback MCP bridge for sandboxed OpenClaw instances (`ProtectHome=yes`, no Docker socket).
- `policy/`: OpenShell YAML policies (`clawescort-strict.yaml`, `clawescort-provider-profile.yaml`, `clawescort-crosshost.yaml`, `clawescort-dlp-regex.yaml`, `clawescort-github-ro.yaml`).
- `skill/SKILL.md`: OpenClaw skill instructions.
- `scripts/`: `run-demo.sh` (full CLI suite) and `demo_ascii.py` (terminal demo).
- `demo/`: Fixtures (`homelab-cve-alert/`, `homelab-supplychain-attack/`, `broken-openclaw-config/`).

## Requirements

- Linux x86_64 with Landlock and Docker Engine 28+
- NVIDIA OpenShell `v0.1.11` installed and connected (`openshell status`)
- Python 3.10+

## Setup

```bash
git clone https://github.com/mmdmcy/clawescort.git
cd clawescort
docker build -t clawescort-sandbox:latest .
openshell profile lint -f policy/clawescort-provider-profile.yaml
openshell policy lint policy/clawescort-strict.yaml
openshell policy lint policy/clawescort-crosshost.yaml
openshell policy lint policy/clawescort-dlp-regex.yaml
```

## Usage

```bash
# run all 5 OpenShell layers live (~45s)
python3 scripts/demo_ascii.py

# full CLI suite
./scripts/run-demo.sh

# audit any local repo inside an ephemeral zero-egress sandbox
python3 src/clawescort_mcp.py --cli audit --repo /path/to/repo --cmd "python3 -m unittest -v"

# live web console at http://127.0.0.1:8765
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

If OpenClaw runs under a restricted service user, run `src/clawescort_ui.py` as your user and point `openclaw.json` at `src/clawescort_bridge.py` instead.

## MCP Tools

- `escort_run(command, repo_path?, allow_host?)` — run any shell command (optionally inside a local repo, optionally with a temporary read-only `allow_host` that auto-revokes) inside an ephemeral OpenShell sandbox
- `escort_policy_status` — gateway mTLS status and offline policy lint
- `escort_secretless_proof` — Providers v2 secretless credential injection, `403 credential_endpoint_mismatch`, L7 `POST` deny, and binary attribution (`5/5`)
- `escort_dlp_redaction_proof(payload_text?)` — `openshell/regex` in-flight `sk-...` redaction on any custom payload + OCSF `FINDING:CREATE` telemetry (`2/2`)
- `escort_render_widget(title, result, run_layer)` — returns an animated HTML5 canvas widget (`widget_code`) for OpenClaw's native `show_widget` tool
- `escort_autonomous_hotreload` — zero-restart `v1 -> v2 -> v3` JIT policy allow + auto-revoke (`7/7`)
- `escort_audit_repo(repo_path, test_cmd)` — upload repo via `openshell sandbox upload`, scan for prompt injections, run tests under strict policy
- `escort_apply_and_verify(repo_path, rel_file, old_text, new_text, test_cmd, commit_to_host)` — patch staged copy, verify inside OpenShell, optionally commit to host
- `escort_self_doctor_audit(config_path)` — audit a redacted `openclaw.json` in OpenShell
- `escort_security_probe` — 4-vector Landlock + zero-egress probe
- `escort_l7_probe(repo_slug)` — L7 HTTP method/path policy probe

## License

MIT — see [LICENSE](LICENSE).
