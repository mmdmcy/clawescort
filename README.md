![clawescort banner](assets/clawescort-logo.jpg)

# clawescort

**An OpenClaw security escort that can't touch your host — it spawns a throwaway NVIDIA OpenShell sandbox per untrusted task.**

`clawescort` acts as a general-purpose security escort for OpenClaw — not limited to CVEs or server alerts. It escorts any untrusted OpenClaw work (arbitrary shell commands, untrusted repository audits, sandbox-verified code patches, config checks, and Linux/homelab alerts) into a throwaway **NVIDIA OpenShell (`v0.1.11`)** sandbox deleted on exit, so the agent never touches your host or sees real credentials. Backed by a pluggable read-only health provider (`linux` built-in, optional `lmice` fleet adapter), `clawescort` keeps your existing OpenClaw setup intact — unlike **NemoClaw**'s single long-lived wrapper — and enforces kernel- and proxy-level boundaries that **plain Docker workers** lack (real keys in container `env`, writable `/home/sandbox`, and container restarts to change network policy).

## Bare host vs. NVIDIA OpenShell

| Attack / untrusted action | Bare host (or plain Docker) | `clawescort` + NVIDIA OpenShell (`v0.1.11`) | Measured proof |
| --- | --- | --- | --- |
| Read `/etc/shadow` or write outside workspace | `/home/<user>` writable on host and `/home/sandbox` writable in plain Docker (`/etc/shadow` readable as root) | Landlock LSM read-only root; only `/sandbox` and `/tmp` writable | `PermissionError: [Errno 13]` on `/etc/shadow`, `/usr/local/bin`, and `/home/sandbox` |
| Steal API key from env & replay to attacker host | Real key sits in container `env` (`printenv` / `curl` exfil) | Providers v2 (`openshell-driver-db-credstore`): sandbox sees only `openshell:resolve:env:...`; real key injected out-of-band on exact host match | `HTTP 200` on allowed host, `403 credential_endpoint_mismatch` on cross-host, `Errno 13` on `python3` binary spoofing |
| Leak `sk-...` secret inside an allowed outbound `POST` | Exfiltrated in plaintext | Built-in `openshell/regex` L7 DLP (`mode: redact`, `on_error: fail_closed`) scrubs body in flight | Upstream receives `[REDACTED]` + OCSF `FINDING:CREATE` |
| Mutate upstream via `POST` on a read-only lookup | Allowed unless hand-proxied | L7 HTTP method/path enforcement (`read-only:rest:enforce`) | `403 policy_denied` on `POST` |
| Keep egress open after a CVE advisory lookup | Static allowlist stays open; changing rules restarts container | Zero-restart JIT hot-reload (`v1 -> v2 -> v3`) via `openshell policy update --add-endpoint / --remove-rule --wait` | `v1` blocked -> `v2` `api.osv.dev` `HTTP 200` -> `v3` `0 egress` on same container |

## Four core workflows

With `skill/SKILL.md` installed, OpenClaw maps plain requests to tools and pins the returned `widget_code` via `show_widget`:

1. **Run, audit, or patch untrusted code (`escort_run`, `escort_audit_repo`, `escort_apply_and_verify`):** Run arbitrary commands, scan untrusted repos for prompt injections, or verify a proposed code patch against tests inside a throwaway zero-egress Landlock sandbox before touching the host (`commit_to_host` defaults to `false`). Optional `allow_host` unlocks one read-only HTTPS host and auto-revokes it on exit.
2. **Inspect health in privacy mode (`homelab_status`):** `"How is my homelab doing in privacy mode?"` — reads host or fleet health (`linux` built-in, optional `lmice` adapter), strips hostnames, usernames, private IPs, and repo names (`anonymize=true`), and pins the Caretaker dashboard widget.
3. **Quarantined alert & CVE triage (`homelab_triage_alert`):** Safe triager and fix verifier (never silently mutates the host). Click `Triage` on any alert (or ask `"Triage the top CVE alert in OpenShell"`) — runs in a zero-egress Landlock sandbox (`v1`), hot-reloads read-only `api.osv.dev` (`v2`) when CVEs are present, parses the advisory inside the sandbox, revokes back to zero-egress (`v3`), and checks the remediation command for destructive patterns.
4. **5-layer security proof (`homelab_naughty_elf_gauntlet`):** `"Run the Naughty Elf gauntlet"` — runs all five OpenShell enforcement layers live (Landlock, Providers v2, `openshell/regex` DLP, L7 `POST` deny, `v1 -> v2 -> v3` auto-revoke) and renders the animated result widget.

## 2-minute quickstart

Works on any Linux x86_64 host with Landlock, Docker Engine 28+, and Python 3.10+. Zero third-party Python dependencies; no `lmice` required.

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

Run the core workflows with the built-in zero-dependency `linux` provider:

```bash
# 1. general-purpose sandboxed command execution & repo audit
python3 src/clawescort_mcp.py --cli run --cmd "uname -a"
python3 src/clawescort_mcp.py --cli audit

# 2. anonymized host health snapshot (systemd, disk, load, docker, apt)
CLAWESCORT_PROVIDER=linux python3 src/clawescort_mcp.py --cli homelab-status --anonymize

# 3. quarantined alert/CVE triage in OpenShell (add --allow-host api.osv.dev for JIT v1->v2->v3)
CLAWESCORT_PROVIDER=linux python3 src/clawescort_mcp.py --cli homelab-triage --anonymize

# 4. 5-layer Naughty Elf security gauntlet
CLAWESCORT_PROVIDER=linux python3 src/clawescort_mcp.py --cli gauntlet
```

Start the optional local HTTP/SSE console at `http://127.0.0.1:8765` (Privacy Mode ON by default, CSRF-protected):

```bash
python3 src/clawescort_ui.py
```

When `CLAWESCORT_PROVIDER` is unset (`auto`), `clawescort` uses the optional `lmice` fleet adapter if `lmice` is in `PATH` and falls back to the built-in `linux` provider otherwise.

## OpenClaw setup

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

If OpenClaw runs under a restricted service user (`ProtectHome=yes`, no Docker socket), run `src/clawescort_ui.py` as your user and point `openclaw.json` at `src/clawescort_bridge.py` instead.

## MCP tools

Six everyday workflow tools (plus eight internal OpenShell verification and helper primitives on the same 14-tool MCP server):

| Tool | Purpose |
| --- | --- |
| `homelab_status(provider?, anonymize?)` | Read-only host or fleet health (`linux` built-in, optional `lmice` adapter) with privacy scrubbing and pinned Caretaker widget. |
| `homelab_triage_alert(alert_id?, query?, allow_host?, provider?, anonymize?)` | Triage an alert or CVE inside an ephemeral OpenShell sandbox with Landlock, zero-egress (`v1`), JIT read-only lookup (`v2`), auto-revoke (`v3`), and fix safety checks. |
| `homelab_naughty_elf_gauntlet()` | Run all 5 OpenShell layers live (Landlock, Providers v2, `openshell/regex` DLP, L7 `POST` deny, `v1 -> v2 -> v3` auto-revoke) and render the live result widget. |
| `escort_run(command, repo_path?, allow_host?)` | Run any ad-hoc shell command inside a throwaway OpenShell sandbox, optionally with an auto-revoked read-only `allow_host`. |
| `escort_audit_repo(repo_path, test_cmd)` | Upload a repo via `openshell sandbox upload`, scan for prompt injections, and run tests under strict policy. |
| `escort_apply_and_verify(repo_path, rel_file, old_text, new_text, test_cmd, commit_to_host)` | Patch a staged copy, verify inside OpenShell, and optionally write back to the host (`commit_to_host` defaults to `false`). |

<details>
<summary>Internal OpenShell verification and helper primitives (8 underlying tools exposed on the same MCP server)</summary>

| Tool | Purpose |
| --- | --- |
| `escort_policy_status` | Gateway mTLS status and offline policy lint. |
| `escort_secretless_proof` | Providers v2 secretless credential injection, `403 credential_endpoint_mismatch`, L7 `POST` deny, and binary attribution (`5/5`). |
| `escort_dlp_redaction_proof(payload_text?)` | `openshell/regex` in-flight `sk-...` redaction on a custom payload plus OCSF `FINDING:CREATE` telemetry (`2/2`). |
| `escort_autonomous_hotreload` | Zero-restart `v1 -> v2 -> v3` JIT policy allow and auto-revoke (`7/7`). |
| `escort_security_probe` | 4-vector Landlock and zero-egress probe. |
| `escort_l7_probe(repo_slug)` | L7 HTTP method and path policy probe. |
| `escort_self_doctor_audit(config_path)` | Audit a redacted `openclaw.json` inside OpenShell. |
| `escort_render_widget(title, result, run_layer)` | Build an HTML5 widget (`widget_code`) for OpenClaw's `show_widget` tool. |

</details>

## Layout

- `src/clawescort_mcp.py`: Stdlib-only MCP stdio server and CLI (`--cli`).
- `src/homelab_provider.py`: Pluggable read-only health provider (`linux` built-in, optional `lmice` adapter) and privacy scrubber.
- `src/homelab_triage.py`: Ephemeral OpenShell alert/CVE triage (`v1 -> v2 -> v3`) and 5-layer Naughty Elf gauntlet.
- `src/homelab_widget.py` & `src/clawescort_widget.py`: Self-contained HTML5 `show_widget` builders.
- `src/clawescort_ui.py` & `src/clawescort_bridge.py`: Optional local HTTP/SSE console (`127.0.0.1:8765`) and loopback MCP bridge for restricted OpenClaw service users.
- `policy/`: OpenShell YAML policies (`clawescort-strict.yaml`, `clawescort-provider-profile.yaml`, `clawescort-crosshost.yaml`, `clawescort-dlp-regex.yaml`, `clawescort-github-ro.yaml`).
- `skill/SKILL.md`: OpenClaw skill mapping natural requests to tools and `show_widget`.
- `tests/`, `scripts/`, `demo/`, `Dockerfile`: Unit tests, demo runners, local fixtures, and sandbox image (`clawescort-sandbox:latest`).

## License

MIT — see [LICENSE](LICENSE).
