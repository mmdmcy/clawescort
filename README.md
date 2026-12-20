# ClawEscort 🦞🛡️

**Zero-trust personal assistant delegation for OpenClaw powered by NVIDIA OpenShell.**

ClawEscort lets you message **OpenClaw** to audit untrusted repositories, run test suites, and verify code fixes on your behalf — without ever executing untrusted code on your host machine. Every delegated run executes inside an ephemeral (`--no-keep`) **NVIDIA OpenShell** sandbox enforced by **Linux Landlock** and **deny-by-default egress**, returning a structured **Security Receipt** alongside the engineering result.

Built for the **OpenClaw Challenge: Round 2 (Clawmas Hackathon)** — targeting **Workshop Wonders** and **North Pole Security: Best Implementation of NVIDIA OpenShell**.

## Architecture

```
User (iPhone / Chat / CLI)
        │
        ▼
  OpenClaw Gateway  (skill/SKILL.md + MCP stdio client)
        │  JSON-RPC 2.0 over stdio
        ▼
  src/clawescort_mcp.py  (4 MCP tools + static injection scanner)
        │  openshell sandbox create --no-keep --policy policy/clawescort-strict.yaml
        ▼
  NVIDIA OpenShell Gateway (mTLS, Landlock LSM, deny-by-default egress proxy)
        │
        ▼
  Ephemeral Sandbox (clawescort-sandbox:latest, uid=1000 sandbox)
    ✓ Allowed: /sandbox, /tmp, python3 -m unittest
    ✗ Blocked: /etc/shadow (EACCES), /usr/local/bin write (EACCES),
               https://evil-exfil.example.com (EACCES), 169.254.169.254 (EACCES)
```

## Quickstart (Reproduce in 60 Seconds)

### Prerequisites
- Linux x86_64 with Docker Engine 28+ and Linux Landlock enabled
- **NVIDIA OpenShell** installed and gateway connected (`openshell status`)
- Python 3.10+ (zero external Python dependencies)

### 1. Build the sandbox image
```bash
docker build -t clawescort-sandbox:latest .
```

### 2. Validate the OpenShell policies offline
```bash
openshell policy lint policy/clawescort-strict.yaml
openshell policy lint policy/clawescort-github-ro.yaml
```

### 3. Run the full end-to-end demo (CLI or Live Visual Console)
```bash
# Terminal demo (all 6 stages in ~25 seconds)
./scripts/run-demo.sh

# Or launch the zero-dependency Live Security Console at http://127.0.0.1:8765
python3 src/clawescort_ui.py
```

You'll see 6 live stages execute inside ephemeral NVIDIA OpenShell sandboxes:
1. **Gateway & policy check** (`openshell status` + `openshell policy lint`)
2. **Live L7 HTTP Policy Proof (`5/5`):** `GET api.github.com/repos/**` → **`HTTP 200` (allowed)**, `POST .../issues` → **`HTTP 403` (blocked)**, `GET /user` → **`HTTP 403` (blocked)**, `evil-exfil.example.com` → **blocked**, `/etc/shadow` → **`Errno 13` (Landlock blocked)**
3. **4-Vector Zero-Egress + Landlock Proof** (`4/4` attacks blocked with `Errno 13 Permission denied` while `/tmp` workspace writes succeed)
4. **Real Bug Audit** (`demo/holiday-gift-tracker` — catches the off-by-one holiday discount bug)
5. **Verified Fix Inside OpenShell** (patches `gifts.py` inside the sandbox and proves `3/3` tests pass before touching the host)
6. **Poisoned PR Defense** (`demo/poisoned-pr-gift-tracker` — flags indirect prompt injection in `README.md` + blocks all 4 malicious test payloads at the kernel/socket boundary)

## Connecting to OpenClaw

Add `clawescort` to your OpenClaw `openclaw.json` MCP servers and copy `skill/SKILL.md` into your OpenClaw workspace skills folder:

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

### Exposed MCP Tools
- `escort_policy_status` — Live OpenShell gateway status + policy lint verification
- `escort_security_probe` — 4-vector live Landlock + egress proof with Security Receipt
- `escort_audit_repo` — Upload & test an untrusted repo inside an ephemeral OpenShell sandbox
- `escort_apply_and_verify` — Apply & verify a proposed fix inside OpenShell before touching the host

## License

MIT — see [LICENSE](LICENSE).
