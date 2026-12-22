![clawescort banner](assets/clawescort-logo.jpg)

# clawescort

`clawescort` is a Homelab Caretaker MCP server and OpenClaw skill backed by a pluggable read-only health provider (`linux` built-in, optional `lmice` fleet adapter) and NVIDIA OpenShell (`v0.1.11`). It runs alert and CVE triage, arbitrary shell commands, and a 5-layer security gauntlet inside throwaway per-task sandboxes so untrusted alerts, advisories, and repositories never touch host files or real credentials.

## Why OpenShell (and how this differs from NemoClaw)

NemoClaw wraps the entire OpenClaw agent inside one long-lived sandbox. `clawescort` keeps an existing OpenClaw installation in place and spawns a fresh OpenShell sandbox per untrusted task, deleting it on exit.

Each task runs under five NVIDIA OpenShell `v0.1.11` enforcement layers:

1. **Landlock LSM + zero-egress default (`v1`):** Read-only OS root (`/etc/shadow`, `/usr/local/bin`, and `/home/sandbox` return `Errno 13`), writable `/sandbox` and `/tmp` only, and no outbound network.
2. **Zero-restart JIT policy hot-reload + auto-revoke (`v1 -> v2 -> v3`):** One live sandbox unlocks a single binary-attributed read-only endpoint (`openshell policy update --wait`, e.g. `api.osv.dev` during CVE triage) and revokes back to zero-egress (`--remove-rule --wait`) without restarting.
3. **Secretless credential injection (Providers v2 / `openshell-driver-db-credstore`):** Real API tokens stay in the gateway. The sandbox sees only opaque placeholders (`openshell:resolve:env:...`); OpenShell injects the real token out-of-band on an exact endpoint match and returns `403 credential_endpoint_mismatch` on any other host.
4. **In-flight L7 DLP (`openshell/regex`):** Supervisor middleware scrubs leaked `sk-...` tokens out of allowed outbound HTTP bodies to `[REDACTED]` and emits an OCSF `FINDING:CREATE` event.
5. **OCSF telemetry:** `[OCSF]` deny and DLP lines from `openshell logs <sb> --source sandbox` are collected after each run and pushed to the local SSE console (`127.0.0.1:8765`).

## 2-minute quickstart

Works on any Linux x86_64 host with Landlock, Docker Engine 28+, and Python 3.10+. No `lmice` installation is required.

Pin `OPENSHELL_VERSION=v0.1.11` when installing OpenShell (`v0.1.13` dropped the amd64 `.deb` package and standalone Docker driver tarball):

```bash
curl -LsSf https://raw.githubusercontent.com/NVIDIA/OpenShell/main/install.sh | OPENSHELL_VERSION=v0.1.11 sh
openshell status
git clone https://github.com/mmdmcy/clawescort.git
cd clawescort
docker build -t clawescort-sandbox:latest .
python3 -m unittest discover -s tests -v
```

Lint all five policies/profiles against the local OpenShell CLI:

```bash
openshell profile lint -f policy/clawescort-provider-profile.yaml
openshell policy lint policy/clawescort-strict.yaml
openshell policy lint policy/clawescort-crosshost.yaml
openshell policy lint policy/clawescort-dlp-regex.yaml
openshell policy lint policy/clawescort-github-ro.yaml
```

Run the Caretaker CLI with the built-in zero-dependency `linux` provider:

```bash
# anonymized homelab status snapshot (systemd, disk, load, docker, apt)
CLAWESCORT_PROVIDER=linux python3 src/clawescort_mcp.py --cli homelab-status --anonymize

# quarantined alert/CVE triage inside an ephemeral OpenShell sandbox (optional --allow-host for JIT v1->v2->v3)
CLAWESCORT_PROVIDER=linux python3 src/clawescort_mcp.py --cli homelab-triage --anonymize

# arbitrary command inside a zero-egress Landlock sandbox
python3 src/clawescort_mcp.py --cli run --cmd "cat /etc/shadow || id"

# 5-layer Naughty Elf security gauntlet
CLAWESCORT_PROVIDER=linux python3 src/clawescort_mcp.py --cli gauntlet
```

Start the optional local HTTP/SSE console at `http://127.0.0.1:8765`:

```bash
python3 src/clawescort_ui.py
```

When `CLAWESCORT_PROVIDER` is unset (`auto`), `clawescort` uses the optional `lmice` fleet adapter if `lmice` is in `PATH` and falls back to the built-in `linux` provider otherwise.

## Natural OpenClaw usage

Wire `src/clawescort_mcp.py` into `openclaw.json` and copy `skill/SKILL.md` into `skills/clawescort/`:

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

If OpenClaw runs under a restricted service user (`ProtectHome=yes`, no Docker socket), run `src/clawescort_ui.py` as your user and point `openclaw.json` at `src/clawescort_bridge.py` instead.

With `skill/SKILL.md` installed, OpenClaw maps plain requests to tools and pins the returned `widget_code` via `show_widget` without memorized commands or flags:

- `"How is my homelab doing in privacy mode?"` — calls `homelab_status(anonymize=true)` and pins the Caretaker dashboard widget with hostnames, usernames, and private IPs stripped.
- Click `Triage` in the pinned widget (or ask `"Triage the top CVE alert in OpenShell"`) — calls `homelab_triage_alert`, isolates the alert payload under Landlock + zero-egress (`v1`), hot-reloads read-only `api.osv.dev` (`v2`) when CVEs are present, revokes back to zero-egress (`v3`), and checks the proposed fix for destructive commands.
- `"Run the Naughty Elf gauntlet"` — calls `homelab_naughty_elf_gauntlet` to run all five OpenShell layers in one pass and render the live result widget.
- `"Try reading /etc/shadow in OpenShell"` — calls `escort_run` inside an ephemeral sandbox.

## MCP tools

### Caretaker tools

| Tool | Purpose |
| --- | --- |
| `homelab_status(provider?, anonymize?)` | Read-only host or fleet health (`linux` built-in, optional `lmice` adapter) with privacy scrubbing and pinned Caretaker widget. |
| `homelab_triage_alert(alert_id?, query?, allow_host?, provider?, anonymize?)` | Triage an alert or CVE inside an ephemeral OpenShell sandbox with Landlock, zero-egress (`v1`), JIT read-only lookup (`v2`), auto-revoke (`v3`), and fix safety checks. |
| `homelab_naughty_elf_gauntlet()` | Run the 5-layer OpenShell adversarial gauntlet (Landlock, Providers v2, `openshell/regex` DLP, `v1 -> v2 -> v3` auto-revoke, OCSF telemetry). |
| `escort_run(command, repo_path?, allow_host?)` | Run any shell command inside a throwaway OpenShell sandbox, optionally over an uploaded repo or with a temporary read-only `allow_host` that auto-revokes. |

### OpenShell primitives

| Tool | Purpose |
| --- | --- |
| `escort_policy_status` | Gateway mTLS status and offline policy lint. |
| `escort_secretless_proof` | Providers v2 secretless credential injection, `403 credential_endpoint_mismatch`, L7 `POST` deny, and binary attribution (`5/5`). |
| `escort_dlp_redaction_proof(payload_text?)` | `openshell/regex` in-flight `sk-...` redaction on a custom payload plus OCSF `FINDING:CREATE` telemetry (`2/2`). |
| `escort_autonomous_hotreload` | Zero-restart `v1 -> v2 -> v3` JIT policy allow and auto-revoke (`7/7`). |
| `escort_security_probe` | 4-vector Landlock and zero-egress probe. |
| `escort_l7_probe(repo_slug)` | L7 HTTP method and path policy probe. |
| `escort_audit_repo(repo_path, test_cmd)` | Upload a repo via `openshell sandbox upload`, scan for prompt injections, and run tests under strict policy. |
| `escort_apply_and_verify(repo_path, rel_file, old_text, new_text, test_cmd, commit_to_host)` | Patch a staged copy, verify inside OpenShell, and optionally write back to the host. |
| `escort_self_doctor_audit(config_path)` | Audit a redacted `openclaw.json` inside OpenShell. |
| `escort_render_widget(title, result, run_layer)` | Build an HTML5 widget (`widget_code`) for OpenClaw's `show_widget` tool. |

## Layout

- `src/clawescort_mcp.py`: Stdlib-only MCP stdio server and CLI (`--cli`).
- `src/homelab_provider.py`: Pluggable read-only health provider (`linux` built-in, optional `lmice` adapter) and privacy scrubber.
- `src/homelab_triage.py`: Ephemeral OpenShell alert/CVE triage (`v1 -> v2 -> v3`) and 5-layer Naughty Elf gauntlet.
- `src/homelab_widget.py`: OpenClaw `show_widget` HTML builders for Caretaker status, triage, and gauntlet views.
- `src/clawescort_widget.py`: Base OpenClaw `show_widget` renderer for low-level `escort_*` tools.
- `src/clawescort_ui.py`: Local HTTP/SSE console (`127.0.0.1:8765`) for live sandbox runs and OCSF events.
- `src/clawescort_bridge.py`: Loopback MCP bridge for restricted OpenClaw service users.
- `policy/`: OpenShell YAML policies (`clawescort-strict.yaml`, `clawescort-provider-profile.yaml`, `clawescort-crosshost.yaml`, `clawescort-dlp-regex.yaml`, `clawescort-github-ro.yaml`).
- `skill/SKILL.md`: OpenClaw skill definition mapping natural requests to Caretaker tools and `show_widget`.
- `tests/`: Unit tests for `homelab_provider`, `homelab_triage`, and `homelab_widget`.
- `scripts/`: `run-demo.sh` (CLI suite), `demo_ascii.py` (terminal runner), and `clawescort-status`.
- `demo/`: Local test fixtures (`homelab-cve-alert/`, `homelab-supplychain-attack/`, `broken-openclaw-config/`).
- `Dockerfile`: Sandbox image (`clawescort-sandbox:latest`) with `sandbox` user, Python 3, and `curl`.

## License

MIT — see [LICENSE](LICENSE).
