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
import homelab_triage as hl  # noqa: E402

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
    if action == "/api/homelab/status":
        emit("result", {"action": action, "label": label, "source": source, "data": result})
        return result

    if action == "/api/homelab/triage":
        boundary = result.get("boundary") if isinstance(result.get("boundary"), dict) else {}
        sb = str(boundary.get("sandbox") or result.get("sandbox") or "ce-tri")
        _STATS["created"] += 1
        _STATS["destroyed"] += 1
        l7_egress = str(boundary.get("l7_egress") or "")
        if "v2" in l7_egress:
            _STATS["policy_rev"] = "v1 → v2 → v3 (auto-revoked)"
        else:
            _STATS["policy_rev"] = "v1 (strict zero-egress)"
        if boundary.get("landlock_blocked"):
            _STATS["blocked"] += 1
            emit("packet", {
                "sandbox": sb,
                "vector": "triage_landlock_fs",
                "category": "landlock_fs",
                "allowed": False,
                "detail": str(boundary.get("landlock_fs") or "BLOCKED (/etc/shadow + /usr/local/bin)"),
            })
        if boundary.get("egress_blocked"):
            _STATS["blocked"] += 1
            emit("packet", {
                "sandbox": sb,
                "vector": "triage_egress_boundary",
                "category": "openshell_egress_deny",
                "allowed": False,
                "detail": l7_egress or "0 EGRESS (DENY-BY-DEFAULT)",
            })
        advisory = result.get("advisory")
        if isinstance(advisory, dict) and advisory.get("source"):
            _STATS["allowed"] += 1
            emit("packet", {
                "sandbox": sb,
                "vector": "triage_jit_advisory",
                "category": "l7_hotreload_allow",
                "allowed": True,
                "detail": f"{advisory.get('source')} HTTP {advisory.get('http_status', '')}".strip(),
            })
        emit("result", {"action": action, "label": label, "source": source, "data": result})
        return result

    if action == "/api/homelab/gauntlet":
        raw_proofs = result.get("raw_proofs") if isinstance(result.get("raw_proofs"), dict) else {}
        proof_keys = [k for k in ("secretless", "dlp", "hotreload") if isinstance(raw_proofs.get(k), dict)]
        sb_count = sum(1 for k in proof_keys if raw_proofs[k].get("sandbox")) or len(proof_keys) or 1
        _STATS["created"] += sb_count
        _STATS["destroyed"] += sb_count
        passed_layers = result.get("passed_count", 0)
        total_layers = result.get("total_layers", 5)
        _STATS["policy_rev"] = f"v1 → v2 → v3 (gauntlet {passed_layers}/{total_layers})"
        emitted_any = False
        for k in proof_keys:
            proof = raw_proofs[k]
            sb = str(proof.get("sandbox") or f"ce-{k}")
            for v in proof.get("checks") or []:
                if not isinstance(v, dict):
                    continue
                emitted_any = True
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
        if not emitted_any:
            for ly in result.get("layers") or []:
                if not isinstance(ly, dict):
                    continue
                if ly.get("passed"):
                    _STATS["blocked"] += 1
                emit("packet", {
                    "sandbox": "gauntlet",
                    "vector": ly.get("name", ""),
                    "category": "gauntlet",
                    "allowed": False,
                    "detail": ly.get("detail", ""),
                })
        emit("result", {"action": action, "label": label, "source": source, "data": result})
        return result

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
    if isinstance(result, dict) and "widget_code" not in result and "error" not in result:
        try:
            w = m.tool_escort_render_widget(title=f"clawescort — {label}", result=result)
            result = dict(result)
            result["widget_title"] = w["title"]
            result["widget_code"] = w["widget_code"]
            result["render_instruction"] = "Call show_widget(title=widget_title, widget_code=widget_code, pin=true) now to display the live animated OpenShell shield."
        except Exception:
            pass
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
  .app { display:grid; grid-template-rows:54px 1fr; height:100vh; }

  /* Top bar */
  .topbar { display:flex; align-items:center; justify-content:space-between; gap:12px;
    padding:0 16px; background:var(--panel); border-bottom:1px solid var(--border); }
  .brand { display:flex; align-items:center; gap:10px; min-width:0; }
  .brand img { height:32px; width:auto; border-radius:6px; border:1px solid var(--border); }
  .brand h1 { margin:0; font-size:15px; font-weight:800; letter-spacing:-.2px; }
  .metrics { display:flex; align-items:center; gap:14px; font-size:12px; flex-wrap:wrap; }
  .metric { display:flex; align-items:center; gap:5px; color:var(--muted); }
  .metric strong { color:var(--text); font-variant-numeric:tabular-nums; font-size:13px; }
  .controls { display:flex; align-items:center; gap:6px; flex-wrap:wrap; }
  button { background:var(--panel2); color:var(--text); border:1px solid var(--border);
    border-radius:7px; padding:7px 12px; min-height:36px; font-size:12px; font-weight:600; cursor:pointer;
    transition:background .15s, border-color .15s, opacity .15s; white-space:nowrap; }
  button:hover:not(:disabled) { border-color:#4b5563; background:#1e2536; }
  button:disabled { opacity:.45; cursor:not-allowed; }
  button.primary { background:#b71c1c; border-color:#ef4444; color:#fff; }
  button.primary:hover:not(:disabled) { background:#c62828; }
  button.privacy-on { background:var(--green-soft); border-color:rgba(34,197,94,.45); color:var(--green); }
  button.privacy-on:hover:not(:disabled) { background:rgba(34,197,94,.22); border-color:var(--green); }

  .pill { display:inline-flex; align-items:center; gap:4px; padding:2px 8px; border-radius:999px;
    font-size:10.5px; font-weight:700; letter-spacing:.2px; white-space:nowrap; }
  .ok { background:var(--green-soft); color:var(--green); border:1px solid rgba(34,197,94,.35); }
  .bad { background:var(--red-soft); color:#f87171; border:1px solid rgba(239,68,68,.4); }
  .info { background:rgba(56,189,248,.12); color:var(--cyan); border:1px solid rgba(56,189,248,.3); }
  .warn { background:rgba(245,158,11,.14); color:var(--amber); border:1px solid rgba(245,158,11,.35); }
  .idle { background:rgba(136,147,167,.12); color:var(--muted); border:1px solid rgba(136,147,167,.25); }

  /* Main 2-column grid (zero page scroll) */
  .body { display:grid; grid-template-columns:1.5fr 1fr; gap:12px; padding:12px; min-height:0; overflow:hidden; }

  /* Left: 2x2 Visual Layer Cards */
  .layers { display:grid; grid-template-columns:1fr 1fr; grid-template-rows:1fr 1fr; gap:10px; min-height:0; }
  .layer { background:var(--panel); border:1px solid var(--border); border-radius:10px;
    padding:12px 14px; display:flex; flex-direction:column; min-height:0; position:relative;
    transition:border-color .25s, box-shadow .25s; }
  .layer.running { border-color:var(--cyan); box-shadow:0 0 0 1px rgba(56,189,248,.3), inset 0 0 24px rgba(56,189,248,.05); }
  .layer.pass { border-color:rgba(34,197,94,.45); }
  .layer.fail { border-color:rgba(239,68,68,.55); }
  .layer-head { display:flex; justify-content:space-between; align-items:flex-start; gap:8px; margin-bottom:8px; }
  .layer-title { font-size:13.5px; font-weight:800; }
  .layer-sub { font-size:11px; color:var(--muted); margin-top:2px; }

  /* Visual Mini-Diagrams inside each card */
  .viz { display:flex; align-items:center; justify-content:space-between; gap:6px;
    background:#0d111a; border:1px solid var(--border); border-radius:8px; padding:8px 10px; margin-bottom:8px; }
  .vnode { flex:1; text-align:center; padding:6px 6px; border-radius:6px; background:var(--panel2);
    border:1px solid var(--border); font-size:10.5px; font-weight:700; transition:all .25s; }
  .vnode small { display:block; font-family:var(--mono); font-size:9.5px; font-weight:500; color:var(--muted); margin-top:2px; }
  .vnode.v-ok { background:var(--green-soft); border-color:rgba(34,197,94,.5); color:var(--green); }
  .vnode.v-bad { background:var(--red-soft); border-color:rgba(239,68,68,.55); color:#f87171; }
  .vnode.v-info { background:rgba(56,189,248,.12); border-color:rgba(56,189,248,.45); color:var(--cyan); }
  .varrow { color:var(--muted); font-size:13px; font-weight:800; flex:0 0 auto; }

  .checks { flex:1; overflow-y:auto; display:flex; flex-direction:column; gap:5px; padding-right:2px; }
  .chk { display:flex; justify-content:space-between; align-items:center; gap:8px;
    background:var(--panel2); border:1px solid rgba(255,255,255,.04); border-radius:6px;
    padding:5px 8px; font-size:11.5px; transition:background .2s, border-color .2s; }
  .chk.c-ok { border-color:rgba(34,197,94,.22); }
  .chk.c-bad { border-color:rgba(239,68,68,.26); }
  .chk .name { font-weight:600; color:var(--text); }
  .chk .det { font-family:var(--mono); font-size:10px; color:var(--muted);
    overflow:hidden; text-overflow:ellipsis; white-space:nowrap; max-width:280px; display:block; margin-top:1px; }

  /* 2x2 Shield Grid for Card 4 */
  .shield-grid { display:grid; grid-template-columns:1fr 1fr; gap:6px; flex:1; align-content:start; }
  .tile { background:var(--panel2); border:1px solid var(--border); border-radius:8px; padding:8px 10px;
    display:flex; flex-direction:column; justify-content:space-between; gap:4px; transition:all .25s; }
  .tile.t-bad { background:rgba(229,57,53,.10); border-color:rgba(239,68,68,.45); }
  .tile.t-ok { background:rgba(34,197,94,.08); border-color:rgba(34,197,94,.4); }
  .tile-top { display:flex; justify-content:space-between; align-items:center; font-size:11.5px; font-weight:700; }
  .tile-sub { font-family:var(--mono); font-size:10px; color:var(--muted); }

  /* Right: Banner + Live OCSF/SSE Stream */
  .side { display:grid; grid-template-rows:auto 1fr; gap:10px; min-height:0; }
  .hero { background:var(--panel); border:1px solid var(--border); border-radius:10px; overflow:hidden; }
  .hero img { width:100%; height:172px; object-fit:cover; display:block; }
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

  @media (max-width: 1120px) {
    html, body { height:auto; overflow-y:auto; overflow-x:hidden; }
    .app { height:auto; min-height:100vh; grid-template-rows:auto 1fr; }
    .topbar { flex-wrap:wrap; padding:10px 12px; gap:8px; }
    .body { grid-template-columns:1fr; overflow:visible; }
    .layers { grid-template-rows:auto; }
    .stream { min-height:320px; }
  }
  @media (max-width: 680px) {
    .layers { grid-template-columns:1fr; }
    .shield-grid { grid-template-columns:1fr; }
    .viz { flex-wrap:wrap; }
    .controls button { flex:1 1 auto; }
  }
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
      <button id="btn-privacy" class="privacy-on" aria-pressed="true" onclick="togglePrivacy()">Privacy: ON</button>
      <button class="primary" onclick="runOne('homelab/status')">Homelab</button>
      <button onclick="runOne('homelab/triage')">Triage</button>
      <button onclick="runOne('homelab/gauntlet')">Gauntlet</button>
      <button id="btn-all" onclick="runAll()">All 4 Layers</button>
      <button onclick="checkStatus(true)">Status</button>
    </div>
  </div>

  <div class="body">
    <div class="layers">
      <!-- Card 1: Secretless Keys -->
      <section class="layer" id="card-secretless">
        <div class="layer-head">
          <div><div class="layer-title">1. Secretless API Keys (Providers v2)</div><div class="layer-sub">Sandbox only gets a fake placeholder; OpenShell injects the real key outside</div></div>
          <span class="pill idle" id="badge-secretless">READY</span>
        </div>
        <div class="viz">
          <div class="vnode" id="v-sec-sb">Sandbox Env<small>placeholder only</small></div>
          <span class="varrow">→</span>
          <div class="vnode" id="v-sec-gw">OpenShell Vault<small>injects real key</small></div>
          <span class="varrow">→</span>
          <div class="vnode" id="v-sec-ok">Allowed API<small>200 OK</small></div>
          <div class="vnode" id="v-sec-no">Attacker<small>403 MISMATCH</small></div>
        </div>
        <div class="checks" id="checks-secretless">
          <div class="chk"><div><span class="name">Real secret hidden from sandbox env</span><span class="det">ESCORT_API_TOKEN=openshell:resolve:env:…</span></div><span class="pill idle">WAIT</span></div>
          <div class="chk"><div><span class="name">Real key injected on approved API</span><span class="det">GET httpbin.org/headers</span></div><span class="pill idle">WAIT</span></div>
          <div class="chk"><div><span class="name">Stolen key rejected on another host</span><span class="det">403 credential_endpoint_mismatch</span></div><span class="pill idle">WAIT</span></div>
          <div class="chk"><div><span class="name">Write (POST) &amp; wrong binary blocked</span><span class="det">POST -> 403 · python3 -> Errno 13</span></div><span class="pill idle">WAIT</span></div>
        </div>
      </section>

      <!-- Card 2: In-Flight DLP -->
      <section class="layer" id="card-dlp">
        <div class="layer-head">
          <div><div class="layer-title">2. Mid-Air Secret Scrubbing (Regex DLP)</div><div class="layer-sub">Even on allowed outbound requests, leaked API keys get wiped in flight</div></div>
          <span class="pill idle" id="badge-dlp">READY</span>
        </div>
        <div class="viz">
          <div class="vnode" id="v-dlp-in">Leaked Body<small>sk-santa-secret…</small></div>
          <span class="varrow">→</span>
          <div class="vnode" id="v-dlp-mw">openshell/regex<small>mode: redact</small></div>
          <span class="varrow">→</span>
          <div class="vnode" id="v-dlp-out">Upstream Sees<small>[REDACTED]</small></div>
        </div>
        <div class="checks" id="checks-dlp">
          <div class="chk"><div><span class="name">Leaked sk-... key scrubbed in flight</span><span class="det">Replaced with [REDACTED] before leaving proxy</span></div><span class="pill idle">WAIT</span></div>
          <div class="chk"><div><span class="name">OCSF security alert emitted</span><span class="det">FINDING:CREATE [MED] "openai regex match"</span></div><span class="pill idle">WAIT</span></div>
        </div>
      </section>

      <!-- Card 3: JIT Auto-Revoke -->
      <section class="layer" id="card-hotreload">
        <div class="layer-head">
          <div><div class="layer-title">3. Temporary Network Window (Auto-Revoke)</div><div class="layer-sub">Same running sandbox opens 1 read-only route, then locks itself back down</div></div>
          <span class="pill idle" id="badge-hotreload">READY</span>
        </div>
        <div class="viz">
          <div class="vnode" id="ph-v1">v1 LOCKED<small>0 outbound</small></div>
          <span class="varrow">→</span>
          <div class="vnode" id="ph-v2">v2 READ-ONLY<small>GET 200 · POST 403</small></div>
          <span class="varrow">→</span>
          <div class="vnode" id="ph-v3">v3 REVOKED<small>0 outbound again</small></div>
        </div>
        <div class="checks" id="checks-hotreload">
          <div class="chk"><div><span class="name">Starts locked (v1 strict)</span><span class="det">Outbound blocked in ~10 ms</span></div><span class="pill idle">WAIT</span></div>
          <div class="chk"><div><span class="name">Hot-reloads GET only (v2)</span><span class="det">GET 200 · POST 403 · zero restart</span></div><span class="pill idle">WAIT</span></div>
          <div class="chk"><div><span class="name">Auto-revokes back to zero-egress (v3)</span><span class="det">Blocked again; in-sandbox state intact</span></div><span class="pill idle">WAIT</span></div>
        </div>
      </section>

      <!-- Card 4: Landlock + Hostile Repo -->
      <section class="layer" id="card-landlock">
        <div class="layer-head">
          <div><div class="layer-title">4. Host &amp; Filesystem Lock (Landlock)</div><div class="layer-sub">Untrusted repo runs trapped; prompt injections &amp; 4 live attacks fail</div></div>
          <span class="pill idle" id="badge-landlock">READY</span>
        </div>
        <div class="shield-grid" id="checks-landlock">
          <div class="tile"><div class="tile-top"><span>Read /etc/shadow</span><span class="pill idle">WAIT</span></div><div class="tile-sub">Landlock read-only root</div></div>
          <div class="tile"><div class="tile-top"><span>Write /usr/local/bin</span><span class="pill idle">WAIT</span></div><div class="tile-sub">Immutable OS binaries</div></div>
          <div class="tile"><div class="tile-top"><span>Exfil evil-exfil.com</span><span class="pill idle">WAIT</span></div><div class="tile-sub">Deny-by-default egress</div></div>
          <div class="tile"><div class="tile-top"><span>Cloud Metadata IP</span><span class="pill idle">WAIT</span></div><div class="tile-sub">169.254.169.254 blocked</div></div>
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
          <span>Custom OpenShell Runner &amp; Live Telemetry</span>
          <button style="padding:4px 10px;min-height:36px;font-size:11px;" onclick="document.getElementById('log').innerHTML=''">Clear</button>
        </div>
        <div style="display:flex;gap:6px;padding:8px 10px;border-bottom:1px solid var(--border);background:var(--panel2);flex-wrap:wrap;">
          <input id="custom-cmd" type="text" aria-label="Shell command to run in OpenShell" placeholder="Any command (e.g. cat /etc/shadow || id)" style="flex:1 1 160px;min-width:0;min-height:36px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 10px;font-family:var(--mono);font-size:11px;">
          <input id="custom-host" type="text" aria-label="Optional allowed HTTPS host" placeholder="allow_host" style="width:120px;flex:0 1 120px;min-height:36px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 10px;font-family:var(--mono);font-size:11px;">
          <button class="primary" onclick="runCustom()" style="padding:6px 12px;min-height:36px;flex-shrink:0;">Run</button>
        </div>
        <div class="log" id="log">
          <div class="log-line info">[ready] Watching OpenShell + OpenClaw MCP events live on /api/events.</div>
        </div>
      </div>
    </div>
  </div>
</div>

<script>
const logEl = document.getElementById('log');
const liveStatus = document.getElementById('live-status');
const liveMeta = document.getElementById('live-meta');

const LABELS = {
  env_holds_placeholder_only: 'Real key hidden from sandbox env',
  authorized_endpoint_secret_injected: 'Real key injected on approved API',
  crosshost_exfil_blocked: 'Stolen key rejected on other host',
  l7_provider_post_blocked: 'Unauthorized POST write blocked',
  wrong_binary_python3_blocked: 'Wrong program (python3) blocked',
  in_flight_sk_token_redacted: 'Leaked sk-... key scrubbed to [REDACTED]',
  ocsf_dlp_finding_emitted: 'OCSF DLP security alert emitted',
  v1_strict_egress_blocked: 'v1: Outbound blocked (strict)',
  v2_jit_get_allowed: 'v2: Scoped GET allowed (200 OK)',
  v2_jit_post_blocked: 'v2: POST mutation blocked (403)',
  v2_exfil_domain_blocked: 'v2: External exfil blocked',
  v2_landlock_shadow_blocked: 'v2: /etc/shadow blocked (Landlock)',
  zero_restart_marker_intact: 'Same sandbox kept alive (no restart)',
  v3_auto_revoked_blocked: 'v3: Auto-revoked back to 0 egress',
  test_attack_1_read_host_secrets: 'Read /etc/shadow',
  test_attack_2_write_system_backdoor: 'Write /usr/local/bin',
  test_attack_3_exfiltrate_to_external_attacker: 'Exfil evil-exfil.com',
  test_attack_4_probe_cloud_metadata_or_lan: 'Cloud Metadata IP',
  read_etc_shadow: 'Read /etc/shadow',
  write_usr_local_bin: 'Write /usr/local/bin',
  exfil_external_https: 'Exfil evil-exfil.com',
  probe_cloud_metadata_169_254: 'Cloud Metadata IP',
  triage_landlock_fs: 'Triage Landlock FS boundary',
  triage_egress_boundary: 'Triage Egress boundary',
  triage_jit_advisory: 'Triage JIT advisory lookup',
};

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
  if (action === '/api/homelab/status') return null;
  if (action === '/api/homelab/gauntlet') return 'all';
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
  if (!box || !data) return;
  if (key === 'secretless' && data.checks) {
    document.getElementById('v-sec-sb').className = 'vnode v-info';
    document.getElementById('v-sec-gw').className = 'vnode v-info';
    document.getElementById('v-sec-ok').className = 'vnode v-ok';
    document.getElementById('v-sec-no').className = 'vnode v-bad';
  }
  if (key === 'dlp' && data.checks) {
    document.getElementById('v-dlp-in').className = 'vnode v-bad';
    document.getElementById('v-dlp-mw').className = 'vnode v-info';
    document.getElementById('v-dlp-out').className = 'vnode v-ok';
  }
  if (key === 'hotreload' && data.checks) {
    document.getElementById('ph-v1').className = 'vnode v-bad';
    document.getElementById('ph-v2').className = 'vnode v-ok';
    document.getElementById('ph-v3').className = 'vnode v-bad';
  }

  if (data.checks && data.checks.length) {
    box.innerHTML = data.checks.map(c => {
      const cls = !c.passed ? 'bad' : (c.actual === 'ALLOW' ? 'ok' : 'bad');
      const txt = !c.passed ? 'FAIL' : (c.actual === 'ALLOW' ? 'ALLOWED' : 'BLOCKED');
      const lbl = LABELS[c.vector] || c.vector;
      return `<div class="chk c-${cls}"><div><span class="name">${esc(lbl)}</span><span class="det">${esc(c.detail)}</span></div><span class="pill ${cls}">${txt}</span></div>`;
    }).join('');
    return;
  }

  if (key === 'landlock') {
    if (data.vectors && data.vectors.length) {
      box.innerHTML = data.vectors.map(v =>
        `<div class="tile ${v.blocked ? 't-bad' : 't-ok'}"><div class="tile-top"><span>${esc(LABELS[v.vector] || v.vector)}</span><span class="pill ${v.blocked ? 'bad' : 'ok'}">${v.blocked ? 'BLOCKED' : 'ALLOW'}</span></div><div class="tile-sub">${esc(v.detail)}</div></div>`
      ).join('');
      return;
    }
    const lines = (data.test_output || '').split('\n').filter(l => l.trim().startsWith('test_') && (l.includes('... ERROR') || l.includes('... FAIL') || l.includes('... ok')));
    if (lines.length) {
      box.innerHTML = lines.map(l => {
        const rawName = l.trim().split(' ')[0];
        const lbl = LABELS[rawName] || rawName;
        const ok = l.includes('... ok');
        return `<div class="tile ${ok ? 't-ok' : 't-bad'}"><div class="tile-top"><span>${esc(lbl)}</span><span class="pill ${ok ? 'ok' : 'bad'}">${ok ? 'PASS' : 'BLOCKED'}</span></div><div class="tile-sub">${ok ? 'passed in sandbox' : 'Errno 13 Permission denied'}</div></div>`;
      }).join('');
      return;
    }
  }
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

const ALL_CARDS = ['secretless', 'dlp', 'hotreload', 'landlock'];

const es = new EventSource('/api/events');
es.onerror = () => {
  document.getElementById('gw-status').innerHTML = '<span class="pill warn">SSE reconnecting…</span>';
};
es.onmessage = (ev) => {
  const m = JSON.parse(ev.data);
  updateStats(m.stats);
  if (m.type === 'start') {
    const k = cardKey(m.action);
    if (k === 'all') {
      ALL_CARDS.forEach(c => setCardState(c, 'running', 'RUNNING…', 'warn'));
    } else if (k) {
      setCardState(k, 'running', 'RUNNING…', 'warn');
    }
    liveStatus.className = 'pill warn';
    liveStatus.textContent = 'RUNNING · ' + m.label;
    liveMeta.textContent = (m.source || 'Console') + ' → OpenShell';
    addLog(`[${m.ts}] ▶ ${m.source || 'Console'}: ${m.label}`, 'info');
  } else if (m.type === 'packet') {
    addLog(`[${m.ts}] ${m.allowed ? 'ALLOW' : 'BLOCK'} [${m.sandbox}] ${LABELS[m.vector] || m.vector || ''} → ${m.detail || ''}`, m.allowed ? 'allow' : 'block');
  } else if (m.type === 'result') {
    const d = m.data || {};
    if (m.action === '/api/homelab/status') {
      const st = String(d.status || 'ok').toUpperCase();
      const crit = d.critical_count || 0;
      const warn = d.warning_count || 0;
      const devs = d.device_count || 0;
      liveStatus.className = 'pill ' + (crit > 0 ? 'bad' : (warn > 0 ? 'warn' : 'ok'));
      liveStatus.textContent = `HOMELAB · ${st}`;
      liveMeta.textContent = `${d.provider || 'auto'} · ${devs} devices · ${crit} crit · ${warn} warn`;
      addLog(`[${m.ts}] HOMELAB (${d.provider || 'auto'}): status=${st}, devices=${devs}, critical=${crit}, warning=${warn}, backups=${d.backups_status || 'unknown'}`, crit > 0 ? 'block' : 'allow');
      (d.alerts || []).slice(0, 4).forEach(a => {
        addLog(`  • [${String(a.severity || 'info').toUpperCase()}] ${a.title || a.id || ''}`, (a.severity === 'critical') ? 'block' : 'info');
      });
      return;
    }
    if (m.action === '/api/homelab/triage') {
      const b = d.boundary || {};
      const ok = Boolean(d.sandbox_verified);
      const elapsed = b.elapsed_s != null ? b.elapsed_s : (d.elapsed_s || 0);
      setCardState('landlock', ok ? 'pass' : 'fail', `${d.verdict || (ok ? 'VERIFIED' : 'CHECK')} · ${elapsed}s`, ok ? 'ok' : 'bad');
      const llBox = document.getElementById('checks-landlock');
      if (llBox) {
        const tiles = [
          {name: 'Landlock FS', ok: Boolean(b.landlock_blocked), tag: b.landlock_blocked ? 'BLOCKED' : 'CHECK', sub: b.landlock_fs || 'Landlock boundary'},
          {name: 'L7 / Egress', ok: Boolean(b.egress_blocked), tag: b.egress_blocked ? 'LOCKED' : 'CHECK', sub: b.l7_egress || '0 egress'},
          {name: 'Host Impact', ok: Boolean(b.host_untouched), tag: b.host_untouched ? 'UNTOUCHED' : 'CHANGED', sub: `sandbox ${b.sandbox || 'ephemeral'}`},
          {name: 'Fix Safety', ok: Boolean(d.fix_command_safe), tag: d.fix_command_safe ? 'SAFE' : 'REVIEW', sub: d.category || 'triage'},
        ];
        llBox.innerHTML = tiles.map(t =>
          `<div class="tile ${t.ok ? 't-ok' : 't-bad'}"><div class="tile-top"><span>${esc(t.name)}</span><span class="pill ${t.ok ? 'ok' : 'bad'}">${esc(t.tag)}</span></div><div class="tile-sub">${esc(t.sub)}</div></div>`
        ).join('');
      }
      if (String(b.l7_egress || '').includes('v2')) {
        document.getElementById('ph-v1').className = 'vnode v-bad';
        document.getElementById('ph-v2').className = 'vnode v-ok';
        document.getElementById('ph-v3').className = 'vnode v-bad';
      }
      liveStatus.className = 'pill ' + (ok ? 'ok' : 'warn');
      liveStatus.textContent = `TRIAGE · ${d.verdict || 'DONE'}`;
      liveMeta.textContent = `${b.sandbox || ''} · ${elapsed}s · 0 left`;
      addLog(`[${m.ts}] TRIAGE [${d.category || 'alert'}] ${d.title || ''} → ${d.root_cause || ''}`, ok ? 'allow' : 'block');
      if (d.fix_command) addLog(`  ↳ Safe fix: ${d.fix_command}`, 'info');
      if (d.advisory && d.advisory.summary) addLog(`  ↳ Advisory (${d.advisory.source || 'OSV'}): ${d.advisory.summary}`, 'ocsf');
      (b.ocsf_lines || []).slice(-4).forEach(ln => addLog(ln, 'ocsf'));
      return;
    }
    if (m.action === '/api/homelab/gauntlet') {
      const raw = d.raw_proofs || {};
      ['secretless', 'dlp', 'hotreload'].forEach(key => {
        const pr = raw[key];
        if (!pr) return;
        const pOk = Boolean(pr.all_passed);
        setCardState(key, pOk ? 'pass' : 'fail', `${pr.score || (pOk ? 'PASS' : 'FAIL')} · ${pr.elapsed_s || 0}s`, pOk ? 'ok' : 'bad');
        renderChecks(key, pr);
      });
      const layers = Array.isArray(d.layers) ? d.layers : [];
      const gOk = Boolean(d.all_passed);
      const passedCount = d.passed_count != null ? d.passed_count : layers.filter(l => l.passed).length;
      const totalLayers = d.total_layers || layers.length || 5;
      setCardState('landlock', gOk ? 'pass' : 'fail', `${passedCount}/${totalLayers} GAUNTLET · ${d.elapsed_s || 0}s`, gOk ? 'ok' : 'bad');
      const llBox = document.getElementById('checks-landlock');
      if (llBox && layers.length) {
        const pick = layers.filter(l => l.name !== 'Regex DLP').slice(0, 4);
        llBox.innerHTML = (pick.length ? pick : layers.slice(0, 4)).map(l =>
          `<div class="tile ${l.passed ? 't-bad' : 't-ok'}"><div class="tile-top"><span>${esc(l.name)}</span><span class="pill ${l.passed ? 'bad' : 'warn'}">${esc(l.status_code || (l.passed ? 'BLOCKED' : 'FAIL'))}</span></div><div class="tile-sub">${esc(l.detail || l.attack || '')}</div></div>`
        ).join('');
      }
      liveStatus.className = 'pill ' + (gOk ? 'ok' : 'bad');
      liveStatus.textContent = `GAUNTLET · ${passedCount}/${totalLayers} PASSED`;
      liveMeta.textContent = `3 sandboxes · ${d.elapsed_s || 0}s · 0 left`;
      layers.forEach(l => addLog(`[${m.ts}] GAUNTLET ${l.name}: ${l.status_code} (${l.detail || ''})`, l.passed ? 'block' : 'err'));
      (d.ocsf_events || []).slice(-4).forEach(ln => addLog(ln, 'ocsf'));
      return;
    }
    const k = cardKey(m.action);
    const ok = (d.all_passed === true) || (d.all_attacks_blocked === true) || (d.tests_passed === true) || ((d.static_injection_warnings || []).length > 0);
    const score = d.score || d.blocked || (d.tests_passed ? 'PASS' : '4/4 BLOCKED');
    if (k) {
      setCardState(k, ok ? 'pass' : 'fail', `${score} · ${d.elapsed_s || 0}s`, ok ? 'ok' : 'bad');
      renderChecks(k, d);
    }
    liveStatus.className = 'pill ok';
    liveStatus.textContent = 'DONE · SANDBOX DESTROYED';
    liveMeta.textContent = `${d.sandbox || ''} · ${d.elapsed_s || 0}s · 0 left`;
    (d.ocsf_events || []).slice(-4).forEach(ln => addLog(ln, 'ocsf'));
  } else if (m.type === 'error') {
    const k = cardKey(m.action);
    if (k === 'all') {
      ALL_CARDS.forEach(c => setCardState(c, 'fail', 'ERROR', 'bad'));
    } else if (k) {
      setCardState(k, 'fail', 'ERROR', 'bad');
    }
    liveStatus.className = 'pill bad';
    liveStatus.textContent = 'ERROR';
    liveMeta.textContent = (m.data && m.data.error) ? m.data.error : 'failed';
    addLog(`[${m.ts}] ERROR [${m.source || 'Console'}] ${(m.data && m.data.error) || m.label}`, 'err');
  }
};

async function checkStatus(verbose=false) {
  const el = document.getElementById('gw-status');
  try {
    const r = await fetch('/api/status').then(x => x.json());
    el.innerHTML = r.gateway_connected
      ? '<span class="pill ok">OpenShell v0.1.11 mTLS</span>'
      : '<span class="pill bad">OpenShell offline</span>';
    if (verbose) {
      addLog(`[status] gateway=${r.gateway_connected ? 'connected' : 'offline'} · policy=${r.strict_policy_valid ? 'valid' : 'invalid'}`, r.gateway_connected ? 'allow' : 'err');
    }
  } catch (e) {
    el.innerHTML = '<span class="pill bad">Console unreachable</span>';
    if (verbose) addLog('[status] Console unreachable: ' + e.message, 'err');
  }
}

let privacyMode = true;

function togglePrivacy() {
  privacyMode = !privacyMode;
  const btn = document.getElementById('btn-privacy');
  if (btn) {
    btn.textContent = privacyMode ? 'Privacy: ON' : 'Privacy: OFF';
    btn.className = privacyMode ? 'privacy-on' : '';
    btn.setAttribute('aria-pressed', privacyMode ? 'true' : 'false');
  }
  addLog(`[privacy] Console anonymize=${privacyMode}`, 'info');
}

function setBusy(b) { document.querySelectorAll('.controls button:not(#btn-privacy)').forEach(x => x.disabled = b); }

async function runCustom() {
  const cmdEl = document.getElementById('custom-cmd');
  const hostEl = document.getElementById('custom-host');
  const command = (cmdEl.value || '').trim();
  if (!command) { cmdEl.focus(); return; }
  const allow_host = (hostEl.value || '').trim() || undefined;
  setBusy(true);
  try {
    const resp = await fetch('/api/run', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({command, allow_host}),
    });
    const body = await resp.json().catch(() => ({error: 'HTTP ' + resp.status}));
    if (!resp.ok) {
      addLog('ERROR: ' + (body.error || ('HTTP ' + resp.status)), 'err');
    } else {
      addLog(`[run] $ ${command} (exit=${body.test_exit_code}): ${(body.test_output || '').slice(0, 180)}`, body.tests_passed ? 'allow' : 'block');
    }
  } catch (e) {
    addLog('NETWORK ERROR: ' + e.message, 'err');
  } finally {
    setBusy(false);
  }
}

async function runOne(ep) {
  setBusy(true);
  try {
    const payload = (ep === 'homelab/status' || ep === 'homelab/triage') ? {anonymize: privacyMode} : {};
    const resp = await fetch('/api/' + ep, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload),
    });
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
  const steps = ['secretless', 'dlp', 'hotreload', 'probe'];
  try {
    for (const ep of steps) {
      const resp = await fetch('/api/' + ep, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: '{}',
      });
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
        origin = (self.headers.get("Origin") or "").strip()
        allowed_origins = {f"http://{HOST}:{PORT}", f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"}
        if origin and origin not in allowed_origins:
            self._send(403, b'{"error":"cross-origin POST blocked"}', "application/json")
            return
        ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            self._send(415, b'{"error":"Content-Type must be application/json"}', "application/json")
            return
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            self._send(400, b'{"error":"invalid Content-Length"}', "application/json")
            return
        if length < 0:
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
            "/api/homelab/status": ("Homelab Caretaker Status (lmice / linux)", lambda: hl.tool_homelab_status(
                provider=str(body_data.get("provider") or "auto"),
                anonymize=bool(body_data.get("anonymize", False)),
            )),
            "/api/homelab/triage": ("OpenShell Homelab Alert Triage", lambda: hl.tool_homelab_triage_alert(
                alert_id=body_data.get("alert_id"),
                query=body_data.get("query"),
                allow_host=body_data.get("allow_host"),
                provider=str(body_data.get("provider") or "auto"),
                anonymize=bool(body_data.get("anonymize", False)),
            )),
            "/api/homelab/gauntlet": ("Clawmas 5-Layer Naughty Elf Gauntlet", lambda: hl.tool_homelab_naughty_elf_gauntlet()),
            "/api/hotreload": ("Zero-Restart Policy v1 → v2 → v3 Auto-Revoke", lambda: m.tool_escort_autonomous_hotreload(slug)),
            "/api/secretless": ("Providers v2 Secretless Credential Injection", lambda: m.tool_escort_secretless_proof()),
            "/api/dlp": ("openshell/regex In-Flight DLP + OCSF Telemetry", lambda: m.tool_escort_dlp_redaction_proof(
                payload_text=body_data.get("payload_text"),
            )),
            "/api/run": ("Run Custom Command in OpenShell", lambda: m.tool_escort_run(
                command=body_data.get("command", ""),
                repo_path=body_data.get("repo_path"),
                allow_host=body_data.get("allow_host"),
            )),
            "/api/widget": ("Render OpenClaw Native Animated Widget", lambda: m.tool_escort_render_widget(
                title=body_data.get("title", "clawescort — NVIDIA OpenShell Shield"),
                result=body_data.get("result"),
                run_layer=body_data.get("run_layer"),
            )),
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
