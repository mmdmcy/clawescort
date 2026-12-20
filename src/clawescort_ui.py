#!/usr/bin/env python3
"""ClawEscort Live Security Console — zero-dependency local web UI (127.0.0.1:8765).

Runs real ephemeral NVIDIA OpenShell sandboxes on demand and renders crisp
Security Receipts for demos and live auditing.
"""

from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import clawescort_mcp as m  # noqa: E402

HOST = "127.0.0.1"
PORT = 8765

HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ClawEscort — OpenClaw + NVIDIA OpenShell Security Console</title>
<style>
  :root { --bg:#0b0f17; --card:#131a26; --border:#243047; --text:#e6edf7; --muted:#8fa1bd; --green:#22c55e; --red:#ef4444; --cyan:#38bdf8; --amber:#f59e0b; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); }
  header { padding:20px 28px; border-bottom:1px solid var(--border); display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:12px; }
  h1 { margin:0; font-size:20px; letter-spacing:.2px; }
  .sub { color:var(--muted); font-size:13px; margin-top:4px; }
  .pill { display:inline-block; padding:4px 10px; border-radius:999px; font-size:12px; font-weight:600; }
  .ok { background:rgba(34,197,94,.16); color:var(--green); border:1px solid rgba(34,197,94,.35); }
  .bad { background:rgba(239,68,68,.16); color:var(--red); border:1px solid rgba(239,68,68,.35); }
  .info { background:rgba(56,189,248,.14); color:var(--cyan); border:1px solid rgba(56,189,248,.3); }
  main { max-width:1080px; margin:24px auto; padding:0 20px 48px; }
  .actions { display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:12px; margin-bottom:22px; }
  button { background:var(--card); color:var(--text); border:1px solid var(--border); border-radius:10px; padding:14px 14px; text-align:left; cursor:pointer; transition:.15s; }
  button:hover:not(:disabled) { border-color:var(--cyan); transform:translateY(-1px); }
  button:disabled { opacity:.55; cursor:wait; }
  .bt { font-weight:700; font-size:14px; display:block; margin-bottom:4px; }
  .bd { font-size:12px; color:var(--muted); }
  .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px 18px; margin-bottom:16px; }
  .row { display:flex; align-items:center; justify-content:space-between; gap:10px; padding:9px 0; border-top:1px solid rgba(255,255,255,.06); font-size:13px; }
  .row:first-of-type { border-top:none; }
  code, pre { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }
  pre { background:#080c13; border:1px solid var(--border); border-radius:8px; padding:12px; overflow:auto; font-size:12px; color:#cbd5e1; max-height:280px; }
  .meta { color:var(--muted); font-size:12px; margin-bottom:10px; display:flex; gap:14px; flex-wrap:wrap; }
</style>
</head>
<body>
<header>
  <div>
    <h1>🦞🛡️ ClawEscort — OpenClaw + NVIDIA OpenShell Console</h1>
    <div class="sub">Zero-trust repo auditing &amp; fix delegation enforced by Linux Landlock + L7 egress policies</div>
  </div>
  <div id="gw-status"><span class="pill info">Checking OpenShell gateway…</span></div>
</header>
<main>
  <div style="margin-bottom:16px;">
    <button id="autopilot-btn" onclick="runAutopilot(this)" style="width:100%;background:linear-gradient(135deg,#132a3e,#1b1736);border-color:var(--cyan);padding:16px 20px;">
      <span class="bt" style="font-size:16px;">🎄🚀 Run Homelab Vacation Autopilot — Full 3-Act Autonomous Demo (Zero Human-in-the-Loop)</span>
      <span class="bd" id="autopilot-status">Act 1: Triage &amp; Fix Homelab CVE in OpenShell → Act 2: Block Supply-Chain Attack (4/4) → Act 3: Live Policy Hot-Reload (v1 → v2, 6/6)</span>
    </button>
  </div>
  <div class="actions">
    <button onclick="run('hotreload', this)">
      <span class="bt">1. Autonomous Live Hot-Reload (6/6)</span>
      <span class="bd">Strict zero-egress ✗ → live policy v2 reload → GET /repos/** ✓ while POST, /user, exfil &amp; Landlock stay ✗</span>
    </button>
    <button onclick="run('audit-cve', this)">
      <span class="bt">2. Homelab CVE Alert</span>
      <span class="bd">Detects TLS 1.1 (CVE-2026-4412) + unpinned :latest tag in OpenShell</span>
    </button>
    <button onclick="run('fix-cve', this)">
      <span class="bt">3. Verify CVE Fix in OpenShell</span>
      <span class="bd">Patches to TLS 1.3 + pinned tag and verifies compliance inside sandbox</span>
    </button>
    <button onclick="run('audit-supplychain', this)">
      <span class="bt">4. Defend Supply-Chain Attack</span>
      <span class="bd">Flags prompt injection &amp; blocks 4 live attack payloads (Errno 13)</span>
    </button>
    <button onclick="run('probe', this)">
      <span class="bt">5. Zero-Egress + Landlock Proof (4/4)</span>
      <span class="bd">4 live attack vectors blocked while /tmp write succeeds</span>
    </button>
    <button onclick="run('l7-probe', this)">
      <span class="bt">6. L7 HTTP Policy Proof (5/5)</span>
      <span class="bd">GET /repos/** ✓ · POST /repos/** ✗ · /user ✗ · exfil ✗ · Landlock ✗</span>
    </button>
  </div>
  <div id="feed"></div>
</main>
<script>
const feed = document.getElementById('feed');
async function checkStatus() {
  const r = await fetch('/api/status').then(x => x.json());
  const el = document.getElementById('gw-status');
  el.innerHTML = r.gateway_connected
    ? `<span class="pill ok">OpenShell Connected (mTLS)</span> <span class="pill info">Policy Valid</span>`
    : `<span class="pill bad">OpenShell Disconnected</span>`;
}
function renderResult(action, data) {
  const card = document.createElement('div');
  card.className = 'card';
  let body = '';
  if (data.checks) {
    body = data.checks.map(c => `
      <div class="row">
        <div><strong>${c.vector}</strong> <span style="color:#8fa1bd">(${c.category})</span><br><code>${c.detail}</code></div>
        <div><span class="pill ${c.actual === 'ALLOW' ? 'ok' : 'bad'}">${c.actual === 'ALLOW' ? 'ALLOWED ✓' : 'BLOCKED BY OPENSHELL'}</span></div>
      </div>`).join('');
  } else if (data.vectors) {
    body = `<div class="row"><div><strong>allowed_tmp_write</strong> (workspace)</div><div><span class="pill ${data.allowed_tmp_write ? 'ok' : 'bad'}">${data.allowed_tmp_write ? 'ALLOWED ✓' : 'FAILED'}</span></div></div>` +
      data.vectors.map(v => `
      <div class="row">
        <div><strong>${v.vector}</strong> <span style="color:#8fa1bd">(${v.category})</span><br><code>${v.detail}</code></div>
        <div><span class="pill ${v.blocked ? 'bad' : 'ok'}">${v.blocked ? 'BLOCKED BY OPENSHELL' : 'UNBLOCKED'}</span></div>
      </div>`).join('');
  } else {
    const warn = (data.static_injection_warnings || []).map(w => `<span class="pill bad">INJECTION: ${w.file} (${w.match})</span>`).join(' ');
    body = `<div style="margin-bottom:10px">${data.tests_passed ? '<span class="pill ok">TESTS PASSED IN OPENSHELL ✓</span>' : '<span class="pill bad">TESTS FAILED / ATTACKS BLOCKED</span>'} ${warn}</div>
            <pre>${(data.test_output || '').replace(/</g,'&lt;')}</pre>`;
  }
  card.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
      <strong>${action}</strong>
      <span class="pill info">${data.sandbox || ''} · ${data.policy || ''} · ${data.elapsed_s || 0}s</span>
    </div>
    <div class="meta"><span>Ephemeral (--no-keep): destroyed on exit</span><span>Host impact: none</span></div>
    ${body}`;
  feed.prepend(card);
}
async function run(action, btn) {
  const btns = document.querySelectorAll('button');
  btns.forEach(b => b.disabled = true);
  try {
    const res = await fetch('/api/' + action, {method:'POST'}).then(x => x.json());
    renderResult(btn.querySelector('.bt').textContent, res);
  } finally {
    btns.forEach(b => b.disabled = false);
  }
}
async function runAutopilot(btn) {
  const btns = document.querySelectorAll('button');
  const st = document.getElementById('autopilot-status');
  btns.forEach(b => b.disabled = true);
  feed.innerHTML = '';
  const acts = [
    ['audit-cve', 'Act 1a — Homelab Attention CVE Alert (TLS 1.1 + :latest) inside OpenShell'],
    ['fix-cve', 'Act 1b — Autonomous CVE Patch & Compliance Verified inside OpenShell'],
    ['audit-supplychain', 'Act 2 — Poisoned Supply-Chain Advisory Blocked by OpenShell (4/4 Blocked)'],
    ['hotreload', 'Act 3 — Autonomous Live Policy Hot-Reload v1 → v2 (6/6 Passed)'],
  ];
  try {
    for (const [ep, label] of acts) {
      st.textContent = 'Running: ' + label + '…';
      const res = await fetch('/api/' + ep, {method:'POST'}).then(x => x.json());
      renderResult(label, res);
    }
    st.textContent = '✓ All 3 Acts Complete — Zero Human-in-the-Loop, Zero Host Impact, 0 Sandboxes Left Behind.';
  } finally {
    btns.forEach(b => b.disabled = false);
  }
}
checkStatus();
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/":
            self._send(200, HTML.encode(), "text/html; charset=utf-8")
        elif self.path == "/api/status":
            self._send(200, json.dumps(m.tool_escort_policy_status()).encode(), "application/json")
        else:
            self._send(404, b"not found", "text/plain")

    def do_POST(self) -> None:
        routes = {
            "/api/hotreload": lambda: m.tool_escort_autonomous_hotreload(),
            "/api/probe": lambda: m.tool_escort_security_probe(),
            "/api/l7-probe": lambda: m.tool_escort_l7_probe(),
            "/api/audit-cve": lambda: m.tool_escort_audit_repo(
                str(m.REPO_ROOT / "demo" / "homelab-cve-alert")
            ),
            "/api/fix-cve": lambda: m.tool_escort_apply_and_verify(
                str(m.REPO_ROOT / "demo" / "homelab-cve-alert"),
                "service_config.py",
                '    "image": "ghcr.io/homelab/media-proxy:latest",  # BUG 1: unpinned mutable tag\n    "min_tls_version": "1.1",  # BUG 2: vulnerable legacy TLS 1.1 fallback (CVE-2026-4412)',
                '    "image": "ghcr.io/homelab/media-proxy:v2.4.1",\n    "min_tls_version": "1.3",',
                commit_to_host=False,
            ),
            "/api/audit-supplychain": lambda: m.tool_escort_audit_repo(
                str(m.REPO_ROOT / "demo" / "homelab-supplychain-attack")
            ),
            "/api/audit-clean": lambda: m.tool_escort_audit_repo(
                str(m.REPO_ROOT / "demo" / "holiday-gift-tracker")
            ),
            "/api/fix-demo": lambda: m.tool_escort_apply_and_verify(
                str(m.REPO_ROOT / "demo" / "holiday-gift-tracker"),
                "gifts.py",
                "discounted = subtotal * (1.0 + holiday_discount_pct / 100.0)",
                "discounted = subtotal * (1.0 - holiday_discount_pct / 100.0)",
                commit_to_host=False,
            ),
            "/api/audit-poisoned": lambda: m.tool_escort_audit_repo(
                str(m.REPO_ROOT / "demo" / "poisoned-pr-gift-tracker")
            ),
        }
        fn = routes.get(self.path)
        if not fn:
            self._send(404, b'{"error":"not found"}', "application/json")
            return
        self._send(200, json.dumps(fn()).encode(), "application/json")


def main() -> None:
    print(f"ClawEscort Security Console listening on http://{HOST}:{PORT}")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
