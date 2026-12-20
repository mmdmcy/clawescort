<p align="center">
  <img src="assets/clawescort-logo.jpg" alt="ClawEscort — Medic Lobsters Escorting a Mini-PC Server" width="760">
</p>

# ClawEscort 🦞🚑🛡️

**Zero-trust sandbox escort for OpenClaw powered by NVIDIA OpenShell.**

Let **OpenClaw** audit repos, diagnose broken configs, and verify fixes **autonomously (zero human-in-the-loop)** — without ever giving an AI keys to your host machine. Every run executes inside a throwaway (`--no-keep`) **NVIDIA OpenShell** sandbox enforced by **Linux Landlock** and **L7 HTTP egress policies**.

---

## What It Does

| Use Case | Where You Point It | What OpenClaw + NVIDIA OpenShell Do |
|---|---|---|
| **1. OpenClaw Self-Doctor** | Any redacted `openclaw.json` | Catches misconfigurations (`web_search` missing, `active-memory` mismatch, SSRF `dangerouslyAllowPrivateNetwork: true`, telemetry) and **verifies the repaired config inside OpenShell** before touching your live gateway. |
| **2. Repo / CVE Triage & Verified Fixes** | Any local project or service config (`repo_path`) | Runs tests inside a zero-egress sandbox, diagnoses failing checks (e.g. TLS 1.1 CVE or unpinned `:latest` tag), patches a staged copy, and proves tests pass **before touching the host**. |
| **3. Hostile Payload & Supply-Chain Defense** | Any untrusted PR, script, or advisory | Flags hidden indirect prompt injections and **physically blocks attacks at the kernel & proxy layer** (`/etc/shadow` → `Errno 13`, `/usr/local/bin` write → `Errno 13`, `evil-exfil.example.com` → blocked, `169.254.169.254` → blocked). |

---

## How It Works (30-Second Mental Model)

```
You (iPhone / Chat / CLI)
   │  "Audit my config / repo / advisory"
   ▼
OpenClaw  (MCP stdio client — zero host keys)
   │  Calls ClawEscort MCP tool
   ▼
NVIDIA OpenShell Gateway (mTLS · Landlock LSM · L7 Proxy)
   │  Spins up throwaway sandbox (uid=1000, --no-keep)
   │  • Policy v1 (strict): 0 outbound internet, read-only OS
   │  • Policy v2 (live hot-reload): GET api.github.com/repos/** ONLY
   │      ✓ GET /repos/** -> HTTP 200
   │      ✖ POST /repos/** -> HTTP 403
   │      ✖ GET /user -> HTTP 403
   │      ✖ evil-exfil.example.com -> BLOCKED
   │      ✖ /etc/shadow -> Errno 13 (Landlock)
   ▼
Sandbox destroyed automatically on exit (0 leftovers) + Security Receipt returned
```

---

## Quickstart (Try It Yourself in 60 Seconds)

### Prerequisites
- Linux x86_64 with Docker Engine 28+ and Linux Landlock enabled
- **NVIDIA OpenShell** installed & connected (`openshell status`)
- Python 3.10+ (zero external Python dependencies)

### 1. Clone & build the sandbox image
```bash
git clone https://github.com/mmdmcy/clawescort.git
cd clawescort
docker build -t clawescort-sandbox:latest .
```

### 2. Validate the OpenShell policies offline
```bash
openshell policy lint policy/clawescort-strict.yaml
openshell policy lint policy/clawescort-github-ro.yaml
```

### 3. Launch the Live Animated Security Console (or run the CLI / ASCII demo)
```bash
# Live animated SVG topology + SSE telemetry console at http://127.0.0.1:8765
python3 src/clawescort_ui.py

# Or run the animated ASCII terminal demo (~50s)
python3 scripts/demo_ascii.py

# Or run the full 6-stage CLI verification suite (~45s)
./scripts/run-demo.sh

# Or audit any local repository directly from the CLI
python3 src/clawescort_mcp.py --cli audit --repo /path/to/your/repo --cmd "python3 -m unittest -v"
```

---

## Connect to Any OpenClaw Setup

### Option A — Direct MCP stdio (standard local OpenClaw)
Add to your `openclaw.json` and copy `skill/SKILL.md` into your OpenClaw workspace `skills/clawescort/`:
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

### Option B — Sandboxed OpenClaw (`ProtectHome=yes` / dedicated service user)
Run `python3 src/clawescort_ui.py` on `127.0.0.1:8765` and point OpenClaw's MCP server at `src/clawescort_bridge.py` — OpenClaw stays locked out of `/home` and Docker, while the Live Security Console animates every OpenClaw MCP call in real time over SSE!

### Available MCP Tools (`src/clawescort_mcp.py`)
- `escort_policy_status` — Live OpenShell mTLS status + policy lint
- `escort_audit_repo(repo_path, test_cmd)` — Audit & test any local repo inside zero-egress OpenShell (supports arbitrary repo sizes via `openshell sandbox upload`)
- `escort_apply_and_verify(repo_path, rel_file, old_text, new_text, test_cmd, commit_to_host)` — Verify a proposed patch inside OpenShell before touching the host
- `escort_self_doctor_audit(config_path)` — Audit any redacted `openclaw.json` inside OpenShell
- `escort_autonomous_hotreload(repo_slug)` — Zero-HITL live `openshell policy set --wait` (`v1 → v2`) proof (`6/6`)
- `escort_security_probe` — Live 4-vector Landlock + zero-egress boundary proof
- `escort_l7_probe(repo_slug)` — Live L7 HTTP method/path (`GET /repos/**` vs `POST` & `/user`) proof

*(Option B's `src/clawescort_bridge.py` exposes all of the above over localhost HTTP to the Live Security Console, plus quick demo shortcuts.)*

## License

MIT — see [LICENSE](LICENSE).
