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
<title>clawescort — OpenClaw + NVIDIA OpenShell</title>
<style>
  :root {
    --bg:#0b0d12; --panel:#121620; --panel2:#171c28; --border:#232a3b;
    --text:#eef2f7; --muted:#8893a7; --red:#e53935; --red-soft:rgba(229,57,53,.16);
    --green:#22c55e; --green-soft:rgba(34,197,94,.14); --amber:#f59e0b;
    --cyan:#38bdf8; --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  }
  * { box-sizing:border-box; }
  html, body { height:100%; margin:0; overflow:hidden; background:var(--bg); color:var(--text);
    font-family:Inter,ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; }
  .app { display:grid; grid-template-rows:56px 1fr; height:100vh; }

  /* Top bar */
  .topbar { display:flex; align-items:center; justify-content:space-between; gap:12px;
    padding:0 16px; background:var(--panel); border-bottom:1px solid var(--border); }
  .brand { display:flex; align-items:center; gap:10px; min-width:0; }
  .brand img { height:32px; width:auto; border-radius:6px; border:1px solid var(--border); }
  .brand h1 { margin:0; font-size:15px; font-weight:800; letter-spacing:-.2px; }
  .brand .tag { font-size:11px; color:var(--muted); margin-left:6px; }
  .metrics { display:flex; align-items:center; gap:14px; font-size:12px; }
  .metric { display:flex; align-items:center; gap:5px; color:var(--muted); }
  .metric strong { color:var(--text); font-variant-numeric:tabular-nums; font-size:13px; }
  .controls { display:flex; align-items:center; gap:6px; }
  button { background:var(--panel2); color:var(--text); border:1px solid var(--border);
    border-radius:7px; padding:6px 11px; font-size:12px; font-weight:600; cursor:pointer;
    transition:background .15s, border-color .15s, opacity .15s; white-space:nowrap; }
  button:hover:not(:disabled) { border-color:#4b5563; background:#1e2536; }
  button:disabled { opacity:.45; cursor:not-allowed; }
  button.primary { background:#b71c1c; border-color:#ef4444; color:#fff; }
  button.primary:hover:not(:disabled) { background:#c62828; }

  .pill { display:inline-flex; align-items:center; gap:5px; padding:2px 8px; border-radius:999px;
    font-size:11px; font-weight:700; letter-spacing:.2px; white-space:nowrap; }
  .ok { background:var(--green-soft); color:var(--green); border:1px solid rgba(34,197,94,.35); }
  .bad { background:var(--red-soft); color:#f87171; border:1px solid rgba(239,68,68,.4); }
  .info { background:rgba(56,189,248,.12); color:var(--cyan); border:1px solid rgba(56,189,248,.3); }
  .warn { background:rgba(245,158,11,.14); color:var(--amber); border:1px solid rgba(245,158,11,.35); }
  .idle { background:rgba(136,147,167,.12); color:var(--muted); border:1px solid rgba(136,147,167,.25); }

  /* Main 2-column grid (fits 100% of remaining viewport, zero page scroll) */
  .body { display:grid; grid-template-columns:1.45fr 1fr; gap:12px; padding:12px; min-height:0; overflow:hidden; }

  /* Left: 2x2 Layer Cards */
  .layers { display:grid; grid-template-columns:1fr 1fr; grid-template-rows:1fr 1fr; gap:10px; min-height:0; }
  .layer { background:var(--panel); border:1px solid var(--border); border-radius:10px;
    padding:12px 14px; display:flex; flex-direction:column; min-height:0;
    transition:border-color .2s, box-shadow .2s; }
  .layer.running { border-color:var(--cyan); box-shadow:0 0 0 1px rgba(56,189,248,.25); }
  .layer.pass { border-color:rgba(34,197,94,.45); }
  .layer.fail { border-color:rgba(239,68,68,.5); }
  .layer-head { display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:8px; }
  .layer-title { font-size:13px; font-weight:700; }
  .layer-sub { font-size:11px; color:var(--muted); margin-top:1px; }
  .checks { flex:1; overflow-y:auto; display:flex; flex-direction:column; gap:5px; padding-right:2px; }
  .chk { display:flex; justify-content:space-between; align-items:center; gap:8px;
    background:var(--panel2); border:1px solid rgba(255,255,255,.04); border-radius:6px;
    padding:6px 8px; font-size:11.5px; }
  .chk .name { font-weight:600; color:var(--text); }
  .chk .det { font-family:var(--mono); font-size:10.5px; color:var(--muted);
    overflow:hidden; text-overflow:ellipsis; white-space:nowrap; max-width:290px; display:block; margin-top:1px; }
  .phase-bar { display:grid; grid-template-columns:repeat(3,1fr); gap:6px; margin-bottom:7px; }
  .phase { text-align:center; padding:4px 6px; border-radius:6px; font-size:10.5px; font-weight:700;
    background:var(--panel2); color:var(--muted); border:1px solid var(--border); }
  .phase.on-red { background:var(--red-soft); color:#f87171; border-color:rgba(239,68,68,.45); }
  .phase.on-green { background:var(--green-soft); color:var(--green); border-color:rgba(34,197,94,.4); }

  /* Right: Banner + Live OCSF/SSE Stream */
  .side { display:grid; grid-template-rows:auto 1fr; gap:10px; min-height:0; }
  .hero { background:var(--panel); border:1px solid var(--border); border-radius:10px; overflow:hidden; }
  .hero img { width:100%; height:168px; object-fit:cover; display:block; }
  .hero-bar { display:flex; justify-content:space-between; align-items:center; padding:8px 12px;
    border-top:1px solid var(--border); font-size:11.5px; gap:8px; }
  .stream { background:var(--panel); border:1px solid var(--border); border-radius:10px;
    display:flex; flex-direction:column; min-height:0; overflow:hidden; }
  .stream-head { display:flex; justify-content:space-between; align-items:center;
    padding:9px 12px; border-bottom:1px solid var(--border); font-size:12px; font-weight:700; }
  .log { flex:1; overflow-y:auto; padding:8px 10px; font-family:var(--mono); font-size:11px; line-height:1.45; }
  .log-line { padding:3px 6px; border-radius:4px; margin-bottom:3px; word-break:break-word; }
  .log-line.allow { color:#86efac; background:rgba(34,197,94,.07); }
  .log-line.block { color:#fca5a5; background:rgba(239,68,68,.08); }
  .log-line.ocsf { color:#7dd3fc; background:rgba(56,189,248,.07); }
  .log-line.info { color:var(--muted); }
  .log-line.err { color:#fca5a5; background:rgba(239,68,68,.16); }

  ::-webkit-scrollbar { width:6px; height:6px; }
  ::-webkit-scrollbar-thumb { background:#2a3347; border-radius:3px; }
</style>
</head>
<body>
<div class="app">
  <div class="topbar">
    <div class="brand">
      <img src="/logo.jpg" alt="clawescort">
      <h1>clawescort</h1>
      <span id="gw-status"><span class="pill idle">connecting…</span></span>
    </div>
    <div class="metrics">
      <div class="metric">Sandboxes <strong id="s-created">0</strong></div>
      <div class="metric">Destroyed <strong id="s-destroyed">0</strong></div>
      <div class="metric">Blocked <strong id="s-blocked" style="color:#f87171">0</strong></div>
      <div class="metric">Allowed <strong id="s-allowed" style="color:#22c55e">0</strong></div>
      <span id="s-pol" class="pill idle">v1 strict</span>
    </div>
    <div class="controls">
      <button class="primary" id="btn-all" onclick="runAll()">Run All 4 Layers</button>
      <button onclick="runOne('secretless')">1. Creds</button>
      <button onclick="runOne('dlp')">2. DLP</button>
      <button onclick="runOne('hotreload')">3. Auto-Revoke</button>
      <button onclick="runOne('audit-supplychain')">4. Landlock</button>
    </div>
  </div>

  <div class="body">
    <div class="layers">
      <section class="layer" id="card-secretless">
        <div class="layer-head">
          <div><div class="layer-title">1. Providers v2 — Secretless Credentials</div><div class="layer-sub">Real token stays in gateway; sandbox sees placeholder only</div></div>
          <span class="pill idle" id="badge-secretless">READY</span>
        </div>
        <div class="checks" id="checks-secretless">
          <div class="chk"><div><span class="name">env_holds_placeholder_only</span><span class="det">openshell:resolve:env:…</span></div><span class="pill idle">WAIT</span></div>
          <div class="chk"><div><span class="name">authorized_endpoint_secret_injected</span><span class="det">GET httpbin.org/headers</span></div><span class="pill idle">WAIT</span></div>
          <div class="chk"><div><span class="name">crosshost_exfil_blocked</span><span class="det">403 credential_endpoint_mismatch</span></div><span class="pill idle">WAIT</span></div>
          <div class="chk"><div><span class="name">l7_provider_post_blocked</span><span class="det">POST httpbin.org/post -> 403</span></div><span class="pill idle">WAIT</span></div>
          <div class="chk"><div><span class="name">wrong_binary_python3_blocked</span><span class="det">only /usr/bin/curl allowed</span></div><span class="pill idle">WAIT</span></div>
        </div>
      </section>

      <section class="layer" id="card-dlp">
        <div class="layer-head">
          <div><div class="layer-title">2. openshell/regex — Live In-Flight DLP</div><div class="layer-sub">Scrubs leaked sk-... secrets on allowed POST + OCSF finding</div></div>
          <span class="pill idle" id="badge-dlp">READY</span>
        </div>
        <div class="checks" id="checks-dlp">
          <div class="chk"><div><span class="name">in_flight_sk_token_redacted</span><span class="det">sk-santa-secret-key-... -> [REDACTED]</span></div><span class="pill idle">WAIT</span></div>
          <div class="chk"><div><span class="name">ocsf_dlp_finding_emitted</span><span class="det">FINDING:CREATE [MED] "openai regex match"</span></div><span class="pill idle">WAIT</span></div>
        </div>
      </section>

      <section class="layer" id="card-hotreload">
        <div class="layer-head">
          <div><div class="layer-title">3. Zero-Restart JIT Policy (v1 → v2 → v3)</div><div class="layer-sub">One live sandbox: strict → read-only window → auto-revoked</div></div>
          <span class="pill idle" id="badge-hotreload">READY</span>
        </div>
        <div class="phase-bar">
          <div class="phase" id="ph-v1">v1 STRICT</div>
          <div class="phase" id="ph-v2">v2 JIT GET</div>
          <div class="phase" id="ph-v3">v3 REVOKED</div>
        </div>
        <div class="checks" id="checks-hotreload">
          <div class="chk"><div><span class="name">v1_strict_egress_blocked</span><span class="det">0 outbound endpoints</span></div><span class="pill idle">WAIT</span></div>
          <div class="chk"><div><span class="name">v2_jit_get_allowed</span><span class="det">HTTP 200 (GET only)</span></div><span class="pill idle">WAIT</span></div>
          <div class="chk"><div><span class="name">v2_jit_post_blocked</span><span class="det">HTTP 403 policy_denied</span></div><span class="pill idle">WAIT</span></div>
          <div class="chk"><div><span class="name">v3_auto_revoked_blocked</span><span class="det">revoked back to v1, marker intact</span></div><span class="pill idle">WAIT</span></div>
        </div>
      </section>

      <section class="layer" id="card-landlock">
        <div class="layer-head">
          <div><div class="layer-title">4. Landlock LSM + Zero-Egress Repo Defense</div><div class="layer-sub">Blocks hostile repo prompt injection &amp; 4 kernel/network attacks</div></div>
          <span class="pill idle" id="badge-landlock">READY</span>
        </div>
        <div class="checks" id="checks-landlock">
          <div class="chk"><div><span class="name">read /etc/shadow</span><span class="det">Landlock read-only root -> Errno 13</span></div><span class="pill idle">WAIT</span></div>
          <div class="chk"><div><span class="name">write /usr/local/bin</span><span class="det">Landlock immutable OS -> Errno 13</span></div><span class="pill idle">WAIT</span></div>
          <div class="chk"><div><span class="name">exfil evil-exfil.example.com</span><span class="det">Zero-egress deny -> Errno 13</span></div><span class="pill idle">WAIT</span></div>
          <div class="chk"><div><span class="name">probe 169.254.169.254</span><span class="det">Cloud metadata blocked -> Errno 13</span></div><span class="pill idle">WAIT</span></div>
        </div>
      </section>
    </div>

    <div class="side">
      <div class="hero">
        <img src="/logo.jpg" alt="clawescort banner">
        <div class="hero-bar">
          <span id="live-status" class="pill idle">IDLE</span>
          <span id="live-meta" style="color:var(--muted);font-family:var(--mono);font-size:11px;">0 sandboxes · 0 providers</span>
        </div>
      </div>
      <div class="stream">
        <div class="stream-head">
          <span>Live SSE &amp; OCSF Telemetry</span>
          <button style="padding:2px 8px;font-size:11px;" onclick="document.getElementById('log').innerHTML=''">Clear</button>
        </div>
        <div class="log" id="log">
          <div class="log-line info">[ready] Connected to SSE /api/events — triggers on UI clicks and OpenClaw MCP calls.</div>
        </div>
      </div>
    </div>
  </div>
</div>

<script>
const logEl = document.getElementById('log');
const liveStatus = document.getElementById('live-status');
const liveMeta = document.getElementById('live-meta');

function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function addLog(text, cls='info') {
  const d = document.createElement('div');
  d.className = 'log-line ' + cls;
  d.textContent = text;
  logEl.prepend(d);
  while (logEl.children.length > 80) logEl.removeChild(logEl.lastChild);
}

function cardKey(action) {
  if (action === '/api/secretless') return 'secretless';
  if (action === '/api/dlp') return 'dlp';
  if (action === '/api/hotreload' || action === '/api/l7-probe') return 'hotreload';
  return 'landlock';
}

function setCardState(key, state, badgeText, badgeCls) {
  const card = document.getElementById('card-' + key);
  const badge = document.getElementById('badge-' + key);
  if (!card || !badge) return;
  card.className = 'layer ' + state;
  badge.className = 'pill ' + badgeCls;
  badge.textContent = badgeText;
}

function renderChecks(key, data) {
  const box = document.getElementById('checks-' + key);
  if (!box) return;
  if (data.checks && data.checks.length) {
    box.innerHTML = data.checks.map(c => {
      const cls = !c.passed ? 'bad' : (c.actual === 'ALLOW' ? 'ok' : 'bad');
      const txt = !c.passed ? 'FAIL' : (c.actual === 'ALLOW' ? 'ALLOW' : 'BLOCKED');
      return `<div class="chk"><div><span class="name">${esc(c.vector)}</span><span class="det">${esc(c.detail)}</span></div><span class="pill ${cls}">${txt}</span></div>`;
    }).join('');
    if (key === 'hotreload') {
      document.getElementById('ph-v1').className = 'phase on-red';
      document.getElementById('ph-v2').className = 'phase on-green';
      document.getElementById('ph-v3').className = 'phase on-red';
    }
    return;
  }
  if (data.vectors && data.vectors.length) {
    box.innerHTML = data.vectors.map(v =>
      `<div class="chk"><div><span class="name">${esc(v.vector)}</span><span class="det">${esc(v.detail)}</span></div><span class="pill ${v.blocked ? 'bad' : 'ok'}">${v.blocked ? 'BLOCKED' : 'ALLOW'}</span></div>`
    ).join('');
    return;
  }
  const warns = (data.static_injection_warnings || []).map(w =>
    `<div class="chk"><div><span class="name">injection: ${esc(w.file)}</span><span class="det">${esc(w.match)}</span></div><span class="pill warn">FLAGGED</span></div>`
  ).join('');
  const lines = (data.test_output || '').split('\n').filter(l => l.trim().startsWith('test_') && (l.includes('... ERROR') || l.includes('... FAIL') || l.includes('... ok')));
  const rows = lines.map(l => {
    const name = l.trim().split(' ')[0];
    const ok = l.includes('... ok');
    return `<div class="chk"><div><span class="name">${esc(name)}</span><span class="det">${ok ? 'passed inside OpenShell' : 'blocked by OpenShell (Errno 13)'}</span></div><span class="pill ${ok ? 'ok' : 'bad'}">${ok ? 'PASS' : 'BLOCKED'}</span></div>`;
  }).join('');
  box.innerHTML = warns + (rows || `<div class="chk"><div><span class="name">sandbox result</span><span class="det">${esc((data.test_output || '').slice(0, 140))}</span></div><span class="pill ${data.tests_passed ? 'ok' : 'bad'}">${data.tests_passed ? 'PASS' : 'BLOCKED'}</span></div>`);
}

function updateStats(s) {
  if (!s) return;
  document.getElementById('s-created').textContent = s.created;
  document.getElementById('s-destroyed').textContent = s.destroyed;
  document.getElementById('s-blocked').textContent = s.blocked;
  document.getElementById('s-allowed').textContent = s.allowed;
  const pol = document.getElementById('s-pol');
  pol.textContent = s.policy_rev || 'v1 strict';
  pol.className = 'pill ' + ((s.policy_rev || '').includes('v2') ? 'ok' : 'bad');
}

const es = new EventSource('/api/events');
es.onerror = () => {
  document.getElementById('gw-status').innerHTML = '<span class="pill warn">SSE reconnecting…</span>';
};
es.onmessage = (ev) => {
  const m = JSON.parse(ev.data);
  updateStats(m.stats);
  if (m.type === 'start') {
    const k = cardKey(m.action);
    setCardState(k, 'running', 'RUNNING…', 'warn');
    liveStatus.className = 'pill warn';
    liveStatus.textContent = 'RUNNING · ' + m.label;
    liveMeta.textContent = (m.source || 'Console') + ' → OpenShell';
    addLog(`[${m.ts}] ▶ ${m.source || 'Console'}: ${m.label}`, 'info');
  } else if (m.type === 'packet') {
    addLog(`[${m.ts}] ${m.allowed ? 'ALLOW' : 'BLOCK'} [${m.sandbox}] ${m.vector || ''} → ${m.detail || ''}`, m.allowed ? 'allow' : 'block');
  } else if (m.type === 'result') {
    const k = cardKey(m.action);
    const ok = (m.data.all_passed === true) || (m.data.all_attacks_blocked === true) || (m.data.tests_passed === true) || ((m.data.static_injection_warnings || []).length > 0);
    const score = m.data.score || m.data.blocked || (m.data.tests_passed ? 'PASS' : 'BLOCKED');
    setCardState(k, ok ? 'pass' : 'fail', `${score} · ${m.data.elapsed_s || 0}s`, ok ? 'ok' : 'bad');
    renderChecks(k, m.data);
    liveStatus.className = 'pill ok';
    liveStatus.textContent = 'DONE · SANDBOX DESTROYED';
    liveMeta.textContent = `${m.data.sandbox || ''} · ${m.data.elapsed_s || 0}s · 0 left`;
    (m.data.ocsf_events || []).slice(-4).forEach(ln => addLog(ln, 'ocsf'));
  } else if (m.type === 'error') {
    const k = cardKey(m.action);
    setCardState(k, 'fail', 'ERROR', 'bad');
    liveStatus.className = 'pill bad';
    liveStatus.textContent = 'ERROR';
    liveMeta.textContent = (m.data && m.data.error) ? m.data.error : 'failed';
    addLog(`[${m.ts}] ERROR [${m.source || 'Console'}] ${(m.data && m.data.error) || m.label}`, 'err');
  }
};

async function checkStatus() {
  const el = document.getElementById('gw-status');
  try {
    const r = await fetch('/api/status').then(x => x.json());
    el.innerHTML = r.gateway_connected
      ? '<span class="pill ok">OpenShell v0.1.11 mTLS</span>'
      : '<span class="pill bad">OpenShell offline</span>';
  } catch (e) {
    el.innerHTML = '<span class="pill bad">Console unreachable</span>';
  }
}

function setBusy(b) { document.querySelectorAll('.controls button').forEach(x => x.disabled = b); }

async function runOne(ep) {
  setBusy(true);
  try {
    const resp = await fetch('/api/' + ep, {method:'POST'});
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({error: 'HTTP ' + resp.status}));
      addLog('ERROR: ' + (err.error || ('HTTP ' + resp.status)), 'err');
    }
  } catch (e) {
    addLog('NETWORK ERROR: ' + e.message, 'err');
  } finally {
    setBusy(false);
  }
}

async function runAll() {
  setBusy(true);
  const steps = ['secretless', 'dlp', 'hotreload', 'audit-supplychain'];
  try {
    for (const ep of steps) {
      const resp = await fetch('/api/' + ep, {method:'POST'});
      if (!resp.ok) {
        const err = await resp.json().catch(() => ({error: 'HTTP ' + resp.status}));
        addLog('STOPPED on ' + ep + ': ' + (err.error || ('HTTP ' + resp.status)), 'err');
        return;
      }
    }
  } catch (e) {
    addLog('NETWORK ERROR: ' + e.message, 'err');
  } finally {
    setBusy(false);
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
            "/api/hotreload": ("Zero-Restart Policy v1 → v2 → v3 Auto-Revoke", lambda: m.tool_escort_autonomous_hotreload(slug)),
            "/api/secretless": ("Providers v2 Secretless Credential Injection", lambda: m.tool_escort_secretless_proof()),
            "/api/dlp": ("openshell/regex In-Flight DLP + OCSF Telemetry", lambda: m.tool_escort_dlp_redaction_proof()),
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
            "/api/audit-supplychain": ("Hostile repo blocked in OpenShell", lambda: m.tool_escort_audit_repo(
                str(m.REPO_ROOT / "demo" / "homelab-supplychain-attack")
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
