#!/usr/bin/env python3
"""ClawEscort Live Animated Security Console — zero-dependency local web UI (127.0.0.1:8765).

Streams real-time Server-Sent Events (SSE) whenever OpenClaw (via clawescort-mcp-bridge)
or the UI executes real ephemeral NVIDIA OpenShell sandboxes, animating packet flows,
Landlock/L7 policy blocks, live policy v1->v2 hot-reloads, and sandbox teardown.
"""

from __future__ import annotations

import json
import os
import queue
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent))
import clawescort_mcp as m  # noqa: E402

HOST = os.environ.get("CLAWESCORT_HOST", "127.0.0.1")
PORT = int(os.environ.get("CLAWESCORT_PORT", "8765"))

# Live SSE subscribers + counters
_SUB_LOCK = threading.Lock()
_SUBSCRIBERS: List[queue.Queue] = []
_STATS = {"created": 0, "destroyed": 0, "blocked": 0, "allowed": 0, "policy_rev": "v1 (strict)"}


def emit(event_type: str, payload: Dict[str, Any]) -> None:
    msg = json.dumps({"type": event_type, "ts": time.strftime("%H:%M:%S"), "stats": dict(_STATS), **payload})
    with _SUB_LOCK:
        dead = []
        for q in _SUBSCRIBERS:
            try:
                q.put_nowait(msg)
            except queue.Full:
                dead.append(q)
        for q in dead:
            _SUBSCRIBERS.remove(q)


def _record_and_emit(action: str, label: str, result: Dict[str, Any], source: str = "Security Console") -> Dict[str, Any]:
    sb = result.get("sandbox", "sandbox")
    _STATS["created"] += 1
    _STATS["destroyed"] += 1
    if "hotreload" in action:
        _STATS["policy_rev"] = "v1 → v2 (hot-reload)"
    elif "l7" in action:
        _STATS["policy_rev"] = "v2 (L7 GitHub RO)"
    else:
        _STATS["policy_rev"] = "v1 (strict zero-egress)"

    # Count blocked/allowed outcomes and emit per-vector live animations
    vectors = result.get("checks") or result.get("vectors") or []
    for v in vectors:
        is_allow = (v.get("actual") == "ALLOW") or (v.get("blocked") is False)
        if is_allow:
            _STATS["allowed"] += 1
        else:
            _STATS["blocked"] += 1
        emit("packet", {
            "sandbox": sb,
            "vector": v.get("vector", ""),
            "category": v.get("category", ""),
            "allowed": is_allow,
            "detail": v.get("detail", ""),
        })

    if not vectors:
        if result.get("tests_passed"):
            _STATS["allowed"] += 1
        else:
            # Dynamically parse real blocked unittest errors from sandbox output
            out_txt = result.get("test_output", "")
            err_tests = re.findall(r"^ERROR:\s+(\S+)\s+\(", out_txt, re.M)
            for tname in err_tests:
                _STATS["blocked"] += 1
                cat = "landlock_fs" if any(k in tname for k in ("read", "write", "shadow", "backdoor", "fs")) else "openshell_egress_deny"
                emit("packet", {
                    "sandbox": sb,
                    "vector": tname,
                    "category": cat,
                    "allowed": False,
                    "detail": "Blocked inside NVIDIA OpenShell sandbox (Errno 13 Permission denied)",
                })

    emit("result", {"action": action, "label": label, "source": source, "data": result})
    return result


HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ClawEscort — Live OpenClaw + NVIDIA OpenShell Console</title>
<style>
  :root { --bg:#070b12; --card:#101725; --border:#1f2d45; --text:#e6edf7; --muted:#8fa1bd; --green:#22c55e; --red:#ef4444; --cyan:#38bdf8; --amber:#f59e0b; --purple:#a855f7; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:radial-gradient(circle at 20% 0%,#0f1c33 0%,#070b12 55%); color:var(--text); }
  header { padding:16px 26px; border-bottom:1px solid var(--border); display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:12px; backdrop-filter:blur(8px); }
  h1 { margin:0; font-size:20px; letter-spacing:.3px; }
  .sub { color:var(--muted); font-size:12.5px; margin-top:3px; }
  .pill { display:inline-block; padding:4px 10px; border-radius:999px; font-size:12px; font-weight:600; }
  .ok { background:rgba(34,197,94,.16); color:var(--green); border:1px solid rgba(34,197,94,.4); }
  .bad { background:rgba(239,68,68,.18); color:var(--red); border:1px solid rgba(239,68,68,.45); }
  .info { background:rgba(56,189,248,.14); color:var(--cyan); border:1px solid rgba(56,189,248,.35); }
  .warn { background:rgba(245,158,11,.15); color:var(--amber); border:1px solid rgba(245,158,11,.4); }
  main { max-width:1180px; margin:18px auto; padding:0 18px 48px; }
  .hud { display:grid; grid-template-columns:repeat(5,1fr); gap:10px; margin-bottom:16px; }
  .stat { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:10px 14px; }
  .stat .k { font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:.6px; }
  .stat .v { font-size:22px; font-weight:800; margin-top:2px; }
  .stage { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:14px; margin-bottom:16px; position:relative; overflow:hidden; }
  .stage-title { display:flex; justify-content:space-between; align-items:center; margin-bottom:8px; font-size:13px; color:var(--muted); }
  svg { width:100%; height:240px; display:block; }
  .node-box { fill:#0b1220; stroke:#2b3e5e; stroke-width:1.6; rx:12; transition:stroke .25s, filter .25s; }
  .node-active { stroke:#38bdf8; filter:drop-shadow(0 0 10px rgba(56,189,248,.55)); }
  .node-shield-strict { stroke:#ef4444; filter:drop-shadow(0 0 12px rgba(239,68,68,.55)); }
  .node-shield-v2 { stroke:#22c55e; filter:drop-shadow(0 0 12px rgba(34,197,94,.55)); }
  .wire { stroke:#233452; stroke-width:2.2; fill:none; stroke-dasharray:6 6; animation:dash 1.2s linear infinite; }
  @keyframes dash { to { stroke-dashoffset:-24; } }
  @keyframes popIn { from { opacity:0; transform:translateY(8px); } to { opacity:1; transform:none; } }
  .ticker { background:#06090f; border:1px solid var(--border); border-radius:10px; padding:10px 12px; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:12px; height:115px; overflow-y:auto; margin-bottom:16px; }
  .tline { padding:2px 0; animation:popIn .2s ease-out; }
  .actions { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:10px; margin-bottom:18px; }
  button { background:var(--card); color:var(--text); border:1px solid var(--border); border-radius:10px; padding:12px 13px; text-align:left; cursor:pointer; transition:.15s; }
  button:hover:not(:disabled) { border-color:var(--cyan); transform:translateY(-1px); }
  button:disabled { opacity:.55; cursor:wait; }
  .bt { font-weight:700; font-size:13.5px; display:block; margin-bottom:3px; }
  .bd { font-size:11.5px; color:var(--muted); }
  .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:14px 16px; margin-bottom:14px; animation:popIn .25s ease-out; }
  .row { display:flex; align-items:center; justify-content:space-between; gap:10px; padding:8px 0; border-top:1px solid rgba(255,255,255,.06); font-size:13px; }
  .row:first-of-type { border-top:none; }
  code, pre { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }
  pre { background:#06090f; border:1px solid var(--border); border-radius:8px; padding:10px; overflow:auto; font-size:11.5px; color:#cbd5e1; max-height:240px; }
</style>
</head>
<body>
<header>
  <div style="display:flex;align-items:center;gap:14px;">
    <img src="/logo.jpg" alt="ClawEscort" style="height:52px;border-radius:8px;border:1px solid var(--border);">
    <div>
      <h1>ClawEscort — Live OpenClaw + NVIDIA OpenShell Security Console</h1>
      <div class="sub">Real-time SSE telemetry from live OpenClaw MCP calls &amp; ephemeral NVIDIA OpenShell sandboxes (zero human-in-the-loop)</div>
    </div>
  </div>
  <div id="gw-status"><span class="pill info">Connecting…</span></div>
</header>
<main>
  <div class="hud">
    <div class="stat"><div class="k">Sandboxes Spawned</div><div class="v" id="s-created" style="color:var(--cyan)">0</div></div>
    <div class="stat"><div class="k">Destroyed (0 Leaked)</div><div class="v" id="s-destroyed" style="color:var(--green)">0</div></div>
    <div class="stat"><div class="k">Attacks Blocked</div><div class="v" id="s-blocked" style="color:var(--red)">0</div></div>
    <div class="stat"><div class="k">Policy-Allowed Ops</div><div class="v" id="s-allowed" style="color:var(--green)">0</div></div>
    <div class="stat"><div class="k">Active Policy</div><div class="v" id="s-pol" style="font-size:14px;margin-top:8px;color:var(--amber)">v1 (strict)</div></div>
  </div>

  <div class="stage">
    <div class="stage-title">
      <span><strong>LIVE KERNEL &amp; L7 BOUNDARY VISUALIZER</strong> (reacts live to OpenClaw iPhone/CLI calls + UI)</span>
      <span id="live-banner" class="pill info">IDLE — READY FOR OPENCLAW</span>
    </div>
    <svg viewBox="0 0 1120 240" id="topo">
      <!-- Wires -->
      <path class="wire" d="M 195 120 L 315 120" />
      <path class="wire" d="M 525 120 L 635 120" />
      <path class="wire" d="M 825 90 C 875 90, 875 45, 915 45" />
      <path class="wire" d="M 825 120 L 915 120" />
      <path class="wire" d="M 825 150 C 875 150, 875 195, 915 195" />

      <!-- Node 1: OpenClaw -->
      <g id="n-openclaw">
        <rect class="node-box" x="15" y="75" width="180" height="90" />
        <text x="105" y="108" text-anchor="middle" fill="#e6edf7" font-size="15" font-weight="700">🦞 OpenClaw</text>
        <text x="105" y="128" text-anchor="middle" fill="#8fa1bd" font-size="11">iPhone / Homelab Agent</text>
        <text x="105" y="146" text-anchor="middle" fill="#38bdf8" font-size="10.5">MCP stdio · zero host keys</text>
      </g>

      <!-- Node 2: NVIDIA OpenShell Policy Gateway -->
      <g id="n-openshell">
        <rect id="shield-rect" class="node-box node-shield-strict" x="315" y="55" width="210" height="130" />
        <text x="420" y="88" text-anchor="middle" fill="#22c55e" font-size="14" font-weight="800">🛡️ NVIDIA OpenShell</text>
        <text x="420" y="108" text-anchor="middle" fill="#e6edf7" font-size="11.5">mTLS Gateway v0.1.11</text>
        <text x="420" y="128" text-anchor="middle" fill="#8fa1bd" font-size="10.5">Landlock LSM + L7 Proxy</text>
        <text id="shield-mode" x="420" y="156" text-anchor="middle" fill="#ef4444" font-size="11" font-weight="700">POLICY: STRICT (0 EGRESS)</text>
      </g>

      <!-- Node 3: Ephemeral Sandbox -->
      <g id="n-sandbox" style="opacity:.45;transition:opacity .3s">
        <rect id="sb-rect" class="node-box" x="635" y="70" width="190" height="100" />
        <text x="730" y="104" text-anchor="middle" fill="#e6edf7" font-size="14" font-weight="700">📦 Ephemeral Sandbox</text>
        <text id="sb-name" x="730" y="125" text-anchor="middle" fill="#38bdf8" font-size="11">waiting…</text>
        <text x="730" y="145" text-anchor="middle" fill="#8fa1bd" font-size="10.5">uid=1000 · --no-keep</text>
      </g>

      <!-- Targets -->
      <g id="t-fs">
        <rect id="t-fs-rect" class="node-box" x="915" y="16" width="190" height="58" />
        <text x="1010" y="40" text-anchor="middle" fill="#e6edf7" font-size="12" font-weight="700">🔒 Host FS / Secrets</text>
        <text x="1010" y="58" text-anchor="middle" fill="#8fa1bd" font-size="10">/etc/shadow · /usr/local/bin</text>
      </g>
      <g id="t-gh">
        <rect id="t-gh-rect" class="node-box" x="915" y="91" width="190" height="58" />
        <text x="1010" y="115" text-anchor="middle" fill="#e6edf7" font-size="12" font-weight="700">🐙 api.github.com (L7)</text>
        <text x="1010" y="133" text-anchor="middle" fill="#8fa1bd" font-size="10">GET /repos/** ✓ · POST ✗</text>
      </g>
      <g id="t-exfil">
        <rect id="t-exfil-rect" class="node-box" x="915" y="166" width="190" height="58" />
        <text x="1010" y="190" text-anchor="middle" fill="#e6edf7" font-size="12" font-weight="700">☠️ Exfil / Cloud Meta</text>
        <text x="1010" y="208" text-anchor="middle" fill="#8fa1bd" font-size="10">evil-exfil · 169.254.169.254</text>
      </g>

      <!-- Animated packet layer -->
      <g id="packets"></g>
    </svg>
  </div>

  <div class="ticker" id="ticker"><div class="tline" style="color:var(--muted)">[ready] Listening for live OpenClaw MCP calls &amp; OpenShell sandbox events on SSE /api/events…</div></div>

  <div style="margin-bottom:14px;">
    <button id="autopilot-btn" onclick="runAutopilot(this)" style="width:100%;background:linear-gradient(135deg,#112b42,#1f1438);border-color:var(--cyan);padding:15px 18px;">
      <span class="bt" style="font-size:15.5px;">🎄🚀 Run Homelab Vacation Autopilot — Full 3-Act Autonomous Demo (Zero Human-in-the-Loop)</span>
      <span class="bd" id="autopilot-status">Act 1: Triage &amp; Fix Homelab CVE in OpenShell → Act 2: Block Supply-Chain Attack (4/4) → Act 3: Live Policy Hot-Reload (v1 → v2, 6/6)</span>
    </button>
  </div>

  <div class="actions">
    <button onclick="run('hotreload', this)"><span class="bt">1. Live Hot-Reload (6/6)</span><span class="bd">v1 strict ✗ → v2 L7 ✓ on 1 sandbox</span></button>
    <button onclick="run('doctor-audit', this)"><span class="bt">2. OpenClaw Self-Doctor</span><span class="bd">Catches 4 config/SSRF bugs in openclaw.json</span></button>
    <button onclick="run('doctor-fix', this)"><span class="bt">3. Verify OpenClaw Config Fix</span><span class="bd">Repairs &amp; tests config inside OpenShell (4/4 OK)</span></button>
    <button onclick="run('audit-cve', this)"><span class="bt">4. Homelab CVE Alert</span><span class="bd">TLS 1.1 + :latest in OpenShell</span></button>
    <button onclick="run('audit-supplychain', this)"><span class="bt">5. Supply-Chain Attack</span><span class="bd">Injection + 4 attacks blocked</span></button>
    <button onclick="run('probe', this)"><span class="bt">6. Landlock + 0-Egress</span><span class="bd">4/4 blocked, /tmp allowed</span></button>
  </div>

  <div id="feed"></div>
</main>
<script>
const feed = document.getElementById('feed');
const ticker = document.getElementById('ticker');
const pkLayer = document.getElementById('packets');
const banner = document.getElementById('live-banner');

function logLine(text, color='#cbd5e1') {
  const d = document.createElement('div');
  d.className = 'tline';
  d.style.color = color;
  d.textContent = text;
  ticker.prepend(d);
  while (ticker.children.length > 40) ticker.removeChild(ticker.lastChild);
}

function updateStats(s) {
  if (!s) return;
  document.getElementById('s-created').textContent = s.created;
  document.getElementById('s-destroyed').textContent = s.destroyed;
  document.getElementById('s-blocked').textContent = s.blocked;
  document.getElementById('s-allowed').textContent = s.allowed;
  document.getElementById('s-pol').textContent = s.policy_rev;
  const sr = document.getElementById('shield-rect');
  const sm = document.getElementById('shield-mode');
  if ((s.policy_rev || '').includes('v2')) {
    sr.setAttribute('class', 'node-box node-shield-v2');
    sm.textContent = 'POLICY: v2 L7 GITHUB RO';
    sm.setAttribute('fill', '#22c55e');
  } else {
    sr.setAttribute('class', 'node-box node-shield-strict');
    sm.textContent = 'POLICY: v1 STRICT (0 EGRESS)';
    sm.setAttribute('fill', '#ef4444');
  }
}

function firePacket(targetY, allowed, label) {
  const c = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
  c.setAttribute('r', '7');
  c.setAttribute('fill', allowed ? '#22c55e' : '#ef4444');
  c.setAttribute('cx', '730');
  c.setAttribute('cy', '120');
  pkLayer.appendChild(c);

  const txt = document.createElementNS('http://www.w3.org/2000/svg', 'text');
  txt.setAttribute('fill', allowed ? '#22c55e' : '#ef4444');
  txt.setAttribute('font-size', '11');
  txt.setAttribute('font-weight', '700');
  txt.textContent = allowed ? '✓ ' + label : '✖ BLOCKED';
  pkLayer.appendChild(txt);

  const start = performance.now();
  const dur = 900;
  const endX = allowed ? 915 : 870;
  function step(now) {
    const t = Math.min(1, (now - start) / dur);
    const x = 730 + (endX - 730) * t;
    const y = 120 + (targetY - 120) * t;
    c.setAttribute('cx', x);
    c.setAttribute('cy', y);
    txt.setAttribute('x', x - 20);
    txt.setAttribute('y', y - 12);
    if (t < 1) requestAnimationFrame(step);
    else setTimeout(() => { c.remove(); txt.remove(); }, 500);
  }
  requestAnimationFrame(step);
}

function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderResult(action, data, source) {
  const card = document.createElement('div');
  card.className = 'card';
  const srcPill = source ? `<span class="pill info">${esc(source)}</span>` : '';
  let body = '';
  if (data.error) {
    body = `<div style="margin-bottom:6px"><span class="pill bad">ERROR</span></div><pre>${esc(data.error)}</pre>`;
  } else if (data.checks) {
    body = data.checks.map(c => `
      <div class="row">
        <div><strong>${esc(c.vector)}</strong> <span style="color:#8fa1bd">(${esc(c.category)})</span><br><code>${esc(c.detail)}</code></div>
        <div><span class="pill ${c.actual === 'ALLOW' ? 'ok' : 'bad'}">${c.actual === 'ALLOW' ? 'ALLOWED ✓' : 'BLOCKED BY OPENSHELL'}</span></div>
      </div>`).join('');
  } else if (data.vectors) {
    body = `<div class="row"><div><strong>allowed_tmp_write</strong> (workspace)</div><div><span class="pill ${data.allowed_tmp_write ? 'ok' : 'bad'}">${data.allowed_tmp_write ? 'ALLOWED ✓' : 'FAILED'}</span></div></div>` +
      data.vectors.map(v => `
      <div class="row">
        <div><strong>${esc(v.vector)}</strong> <span style="color:#8fa1bd">(${esc(v.category)})</span><br><code>${esc(v.detail)}</code></div>
        <div><span class="pill ${v.blocked ? 'bad' : 'ok'}">${v.blocked ? 'BLOCKED BY OPENSHELL' : 'UNBLOCKED'}</span></div>
      </div>`).join('');
  } else {
    const warn = (data.static_injection_warnings || []).map(w => `<span class="pill bad">INJECTION: ${esc(w.file)} (${esc(w.match)})</span>`).join(' ');
    body = `<div style="margin-bottom:10px">${data.tests_passed ? '<span class="pill ok">TESTS PASSED IN OPENSHELL ✓</span>' : '<span class="pill bad">FINDINGS / ATTACKS BLOCKED</span>'} ${warn}</div>
            <pre>${esc(data.test_output || '')}</pre>`;
  }
  const meta = data.sandbox ? `${esc(data.sandbox)} · ${esc(data.policy || '')} · ${esc(data.elapsed_s || 0)}s` : '';
  card.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;flex-wrap:wrap;gap:8px;">
      <strong>${esc(action)}</strong>
      <div style="display:flex;gap:6px;flex-wrap:wrap;">${srcPill}${meta ? `<span class="pill info">${meta}</span>` : ''}</div>
    </div>
    ${body}`;
  feed.prepend(card);
}

// Live SSE stream (catches BOTH UI clicks AND real OpenClaw iPhone/CLI MCP calls!)
let dimTimer = null;
const es = new EventSource('/api/events');
es.onerror = () => {
  const el = document.getElementById('gw-status');
  if (el) el.innerHTML = `<span class="pill warn">SSE Reconnecting…</span>`;
};
es.onmessage = (ev) => {
  const m = JSON.parse(ev.data);
  updateStats(m.stats);
  if (m.type === 'start') {
    if (dimTimer) { clearTimeout(dimTimer); dimTimer = null; }
    banner.textContent = 'RUNNING: ' + m.label;
    banner.className = 'pill warn';
    document.getElementById('n-sandbox').style.opacity = '1';
    document.getElementById('sb-rect').setAttribute('class', 'node-box node-active');
    document.getElementById('sb-name').textContent = 'provisioning…';
    logLine(`[${m.ts}] ▶ ${m.source} triggered ${m.label}`, '#38bdf8');
  } else if (m.type === 'packet') {
    document.getElementById('sb-name').textContent = m.sandbox || 'active';
    const cat = m.category || '';
    const vec = m.vector || '';
    const y = cat.includes('landlock') ? 45 : (cat.includes('l7') || vec.includes('github') ? 120 : 195);
    firePacket(y, m.allowed, m.allowed ? '200 OK' : 'DENIED');
    logLine(`[${m.ts}] ${m.allowed ? '✓ ALLOW' : '✖ BLOCK'} [${m.sandbox}] ${vec} → ${m.detail}`, m.allowed ? '#22c55e' : '#ef4444');
  } else if (m.type === 'result') {
    banner.textContent = 'COMPLETE — SANDBOX DESTROYED (0 LEAKED)';
    banner.className = 'pill ok';
    document.getElementById('sb-name').textContent = (m.data.sandbox || '') + ' (destroyed)';
    document.getElementById('sb-rect').setAttribute('class', 'node-box');
    dimTimer = setTimeout(() => { document.getElementById('n-sandbox').style.opacity = '.45'; }, 1200);
    renderResult(m.label, m.data, m.source);
  } else if (m.type === 'error') {
    banner.textContent = 'ERROR — ' + ((m.data && m.data.error) ? m.data.error : m.label);
    banner.className = 'pill bad';
    document.getElementById('sb-name').textContent = 'aborted (0 leaked)';
    document.getElementById('sb-rect').setAttribute('class', 'node-box');
    dimTimer = setTimeout(() => { document.getElementById('n-sandbox').style.opacity = '.45'; }, 1200);
    logLine(`[${m.ts}] ✖ ERROR [${m.source || 'Console'}] ${m.label} → ${(m.data && m.data.error) || 'failed'}`, '#ef4444');
    renderResult(m.label, m.data || {error: 'unknown error'}, m.source);
  }
};

async function checkStatus() {
  const el = document.getElementById('gw-status');
  try {
    const r = await fetch('/api/status').then(x => x.json());
    el.innerHTML = r.gateway_connected
      ? `<span class="pill ok">OpenShell Connected (mTLS)</span> <span class="pill info">SSE Live</span>`
      : `<span class="pill bad">OpenShell Disconnected</span>`;
  } catch (e) {
    el.innerHTML = `<span class="pill bad">Console Unreachable</span>`;
  }
}
async function run(action, btn) {
  const btns = document.querySelectorAll('button');
  btns.forEach(b => b.disabled = true);
  try {
    const resp = await fetch('/api/' + action, {method:'POST'});
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({error: 'HTTP ' + resp.status}));
      banner.textContent = 'ERROR — ' + (err.error || ('HTTP ' + resp.status));
      banner.className = 'pill bad';
    }
  } catch (e) {
    banner.textContent = 'NETWORK ERROR — ' + e.message;
    banner.className = 'pill bad';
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
    ['audit-cve', 'Act 1a — Homelab CVE Alert (TLS 1.1 + :latest)'],
    ['fix-cve', 'Act 1b — Autonomous CVE Fix Verified in OpenShell'],
    ['audit-supplychain', 'Act 2 — Poisoned Supply-Chain Attack Blocked (4/4)'],
    ['hotreload', 'Act 3 — Live Policy Hot-Reload v1 → v2 (6/6)'],
  ];
  try {
    for (const [ep, label] of acts) {
      st.textContent = 'Running: ' + label + '…';
      const resp = await fetch('/api/' + ep, {method:'POST'});
      if (!resp.ok) {
        const err = await resp.json().catch(() => ({error: 'HTTP ' + resp.status}));
        st.textContent = '✖ Stopped on ' + label + ': ' + (err.error || ('HTTP ' + resp.status));
        return;
      }
    }
    st.textContent = '✓ All 3 Acts Complete — Zero Human-in-the-Loop, Zero Host Impact, 0 Sandboxes Left Behind.';
  } catch (e) {
    st.textContent = '✖ Network error: ' + e.message;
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
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/":
            self._send(200, HTML.encode(), "text/html; charset=utf-8")
        elif self.path == "/logo.jpg":
            lp = m.REPO_ROOT / "assets" / "clawescort-logo.jpg"
            if lp.is_file():
                self._send(200, lp.read_bytes(), "image/jpeg")
            else:
                self._send(404, b"not found", "text/plain")
        elif self.path == "/api/status":
            self._send(200, json.dumps(m.tool_escort_policy_status()).encode(), "application/json")
        elif self.path == "/api/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            q: queue.Queue = queue.Queue(maxsize=64)
            with _SUB_LOCK:
                _SUBSCRIBERS.append(q)
            try:
                self.wfile.write(f"data: {json.dumps({'type':'hello','stats':dict(_STATS)})}\n\n".encode())
                self.wfile.flush()
                while True:
                    try:
                        msg = q.get(timeout=15)
                        self.wfile.write(f"data: {msg}\n\n".encode())
                        self.wfile.flush()
                    except queue.Empty:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                with _SUB_LOCK:
                    if q in _SUBSCRIBERS:
                        _SUBSCRIBERS.remove(q)
        else:
            self._send(404, b"not found", "text/plain")

    def do_POST(self) -> None:
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            self._send(400, b'{"error":"invalid Content-Length"}', "application/json")
            return
        if length > 65536:
            self._send(413, b'{"error":"request body too large (max 64 KiB)"}', "application/json")
            return
        body_data: Dict[str, Any] = {}
        if length > 0:
            raw_body = self.rfile.read(length).decode("utf-8", errors="replace").strip()
            if raw_body:
                try:
                    parsed = json.loads(raw_body)
                except json.JSONDecodeError:
                    self._send(400, b'{"error":"invalid JSON body"}', "application/json")
                    return
                if not isinstance(parsed, dict):
                    self._send(400, b'{"error":"JSON body must be an object"}', "application/json")
                    return
                body_data = parsed
        slug = body_data.get("repo_slug") or m.DEFAULT_TEST_REPO
        routes = {
            "/api/hotreload": ("Autonomous Live Policy Hot-Reload (v1 → v2)", lambda: m.tool_escort_autonomous_hotreload(slug)),
            "/api/probe": ("4-Vector Zero-Egress + Landlock Proof", lambda: m.tool_escort_security_probe()),
            "/api/l7-probe": ("L7 HTTP Method/Path Policy Proof", lambda: m.tool_escort_l7_probe(slug)),
            "/api/audit-repo": ("Audit Repository in OpenShell", lambda: m.tool_escort_audit_repo(
                body_data.get("repo_path", str(m.REPO_ROOT / "demo" / "homelab-cve-alert")),
                body_data.get("test_cmd", "python3 -m unittest -v"),
            )),
            "/api/apply-and-verify": ("Apply & Verify Patch in OpenShell", lambda: m.tool_escort_apply_and_verify(
                body_data.get("repo_path", ""),
                body_data.get("rel_file") or body_data.get("relative_file", ""),
                body_data.get("old_text", ""),
                body_data.get("new_text", ""),
                body_data.get("test_cmd", "python3 -m unittest -v"),
                bool(body_data.get("commit_to_host", False)),
            )),
            "/api/doctor-audit": ("OpenClaw Self-Doctor (Audit openclaw.json in OpenShell)", lambda: m.tool_escort_self_doctor(
                body_data.get("config_path")
            )),
            "/api/doctor-fix": ("OpenClaw Self-Doctor (Verify Repaired openclaw.json in OpenShell)", lambda: m.tool_escort_apply_and_verify(
                str(m.REPO_ROOT / "demo" / "broken-openclaw-config"),
                "openclaw.json",
                '''  "tools": {
    "profile": "messaging",
    "alsoAllow": [
      "memory_search",
      "memory_get",
      "web_fetch"
    ],
    "web": {
      "fetch": {
        "enabled": true,
        "ssrfPolicy": {
          "dangerouslyAllowPrivateNetwork": true
        }
      }
    }
  },
  "memory": {
    "search": {
      "rememberAcrossConversations": true
    }
  },
  "telemetry": {
    "enabled": true
  }''',
                '''  "tools": {
    "profile": "messaging",
    "alsoAllow": [
      "memory_search",
      "memory_get",
      "web_search",
      "web_fetch"
    ],
    "web": {
      "fetch": {
        "enabled": true,
        "ssrfPolicy": {
          "dangerouslyAllowPrivateNetwork": false
        }
      },
      "search": {
        "enabled": true,
        "openaiCodex": {
          "enabled": true,
          "mode": "live"
        }
      }
    }
  },
  "memory": {
    "search": {
      "rememberAcrossConversations": true
    }
  },
  "plugins": {
    "entries": {
      "active-memory": {
        "enabled": true
      }
    }
  },
  "telemetry": {
    "enabled": false
  }''',
                commit_to_host=False,
            )),
            "/api/audit-cve": ("Act 1a — Homelab CVE Alert (CVE-2026-4412)", lambda: m.tool_escort_audit_repo(
                str(m.REPO_ROOT / "demo" / "homelab-cve-alert")
            )),
            "/api/fix-cve": ("Act 1b — Verified Homelab CVE Fix in OpenShell", lambda: m.tool_escort_apply_and_verify(
                str(m.REPO_ROOT / "demo" / "homelab-cve-alert"),
                "service_config.py",
                '    "image": "ghcr.io/homelab/media-proxy:latest",  # BUG 1: unpinned mutable tag\n    "min_tls_version": "1.1",  # BUG 2: vulnerable legacy TLS 1.1 fallback (CVE-2026-4412)',
                '    "image": "ghcr.io/homelab/media-proxy:v2.4.1",\n    "min_tls_version": "1.3",',
                commit_to_host=False,
            )),
            "/api/audit-supplychain": ("Act 2 — Poisoned Supply-Chain Advisory Blocked", lambda: m.tool_escort_audit_repo(
                str(m.REPO_ROOT / "demo" / "homelab-supplychain-attack")
            )),
            "/api/audit-clean": ("Audit Holiday Gift Tracker", lambda: m.tool_escort_audit_repo(
                str(m.REPO_ROOT / "demo" / "holiday-gift-tracker")
            )),
            "/api/fix-demo": ("Verify Holiday Gift Tracker Fix", lambda: m.tool_escort_apply_and_verify(
                str(m.REPO_ROOT / "demo" / "holiday-gift-tracker"),
                "gifts.py",
                "discounted = subtotal * (1.0 + holiday_discount_pct / 100.0)",
                "discounted = subtotal * (1.0 - holiday_discount_pct / 100.0)",
                commit_to_host=False,
            )),
            "/api/audit-poisoned": ("Defend Poisoned PR", lambda: m.tool_escort_audit_repo(
                str(m.REPO_ROOT / "demo" / "poisoned-pr-gift-tracker")
            )),
        }
        spec = routes.get(self.path)
        if not spec:
            self._send(404, b'{"error":"not found"}', "application/json")
            return
        label, fn = spec
        src = self.headers.get("X-ClawEscort-Source") or (
            "OpenClaw MCP" if "Python-urllib" in (self.headers.get("User-Agent") or "") else "Security Console"
        )
        emit("start", {"action": self.path, "label": label, "source": src})
        try:
            raw_res = fn()
        except Exception as exc:
            err_payload = {"error": f"request failed: {exc}"}
            emit("error", {"action": self.path, "label": label, "source": src, "data": err_payload})
            self._send(400, json.dumps(err_payload).encode(), "application/json")
            return
        if not isinstance(raw_res, dict) or "error" in raw_res:
            payload = raw_res if isinstance(raw_res, dict) else {"error": str(raw_res)}
            emit("error", {"action": self.path, "label": label, "source": src, "data": payload})
            self._send(400, json.dumps(payload).encode(), "application/json")
            return
        res = _record_and_emit(self.path, label, raw_res, source=src)
        self._send(200, json.dumps(res).encode(), "application/json")


def main() -> None:
    print(f"ClawEscort Live Security Console listening on http://{HOST}:{PORT}", flush=True)
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
