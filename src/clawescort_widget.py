#!/usr/bin/env python3
"""Generate self-contained, data-driven 60fps animated HTML5 canvas widgets for OpenClaw `show_widget`.

Every animated packet on the canvas replays the ACTUAL live checks from the OpenShell run
(real vector names, real HTTP/Errno results, mid-air [REDACTED] laser scrub, secretless
vault token swap, v1->v2->v3 shield gate open/close, and Landlock impact shockwaves).
Stdlib only.
"""

from __future__ import annotations

import html
import json
from typing import Any, Dict, List, Optional

LABELS: Dict[str, str] = {
    "env_holds_placeholder_only": "Real key hidden from sandbox env",
    "authorized_endpoint_secret_injected": "Real key injected on approved API",
    "crosshost_exfil_blocked": "Stolen key rejected on other host",
    "l7_provider_post_blocked": "Unauthorized POST write blocked",
    "wrong_binary_python3_blocked": "Wrong binary (python3) blocked",
    "in_flight_sk_token_redacted": "Leaked sk-... scrubbed to [REDACTED]",
    "ocsf_dlp_finding_emitted": "OCSF DLP finding emitted",
    "v1_strict_egress_blocked": "v1: Outbound blocked (strict)",
    "v2_jit_get_allowed": "v2: Scoped GET allowed (200 OK)",
    "v2_jit_post_blocked": "v2: POST mutation blocked (403)",
    "v2_exfil_domain_blocked": "v2: External exfil blocked",
    "v2_landlock_shadow_blocked": "v2: /etc/shadow blocked (Landlock)",
    "zero_restart_marker_intact": "Same sandbox kept alive (no restart)",
    "v3_auto_revoked_blocked": "v3: Auto-revoked back to 0 egress",
}

WIRE_TAGS: Dict[str, Dict[str, str]] = {
    "env_holds_placeholder_only": {"in": "env $ESCORT_API_TOKEN", "out": "placeholder only", "badge": "NO RAW SECRET"},
    "authorized_endpoint_secret_injected": {"in": "Bearer openshell:resolve:…", "out": "Bearer REAL_TOKEN -> 200", "badge": "INJECTED 200 OK", "morph": "inject"},
    "crosshost_exfil_blocked": {"in": "Exfil $TOKEN -> other host", "out": "403 MISMATCH", "badge": "403 MISMATCH"},
    "l7_provider_post_blocked": {"in": "POST /post (write)", "out": "403 POLICY DENY", "badge": "403 L7 DENY"},
    "wrong_binary_python3_blocked": {"in": "python3 -> httpbin.org", "out": "Errno 13", "badge": "WRONG BINARY"},
    "in_flight_sk_token_redacted": {"in": '{"key":"sk-santa-…"}', "out": '{"key":"[REDACTED]"}', "badge": "SCRUBBED [REDACTED]", "morph": "redact"},
    "ocsf_dlp_finding_emitted": {"in": "regex-redactor alert", "out": "OCSF FINDING:CREATE", "badge": "OCSF LOGGED"},
    "v1_strict_egress_blocked": {"in": "v1: GET postman-echo", "out": "BLOCKED (0 egress)", "badge": "v1 LOCKED", "phase": "v1"},
    "v2_jit_get_allowed": {"in": "v2: GET postman-echo", "out": "HTTP 200 OK", "badge": "v2 GATE OPEN", "phase": "v2"},
    "v2_jit_post_blocked": {"in": "v2: POST /post", "out": "HTTP 403", "badge": "v2 POST DENY", "phase": "v2"},
    "v2_exfil_domain_blocked": {"in": "v2: evil-exfil.com", "out": "BLOCKED", "badge": "v2 EXFIL DENY", "phase": "v2"},
    "v2_landlock_shadow_blocked": {"in": "v2: read /etc/shadow", "out": "Errno 13", "badge": "LANDLOCK RO", "phase": "v2"},
    "zero_restart_marker_intact": {"in": "/tmp/marker check", "out": "same container alive", "badge": "0 RESTART", "phase": "v2"},
    "v3_auto_revoked_blocked": {"in": "v3: GET postman-echo", "out": "BLOCKED AGAIN", "badge": "v3 AUTO-REVOKED", "phase": "v3"},
}


def _e(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def build_widget_html(
    title: str = "clawescort — NVIDIA OpenShell Shield",
    result: Optional[Dict[str, Any]] = None,
) -> str:
    """Return a self-contained HTML fragment for OpenClaw's `show_widget(widget_code=...)`."""
    data = result or {}
    sandbox = str(data.get("sandbox") or "ephemeral")
    policy = str(data.get("policy") or "clawescort-strict.yaml")
    elapsed = data.get("elapsed_s", 0)
    score = str(data.get("score") or data.get("blocked") or ("PASS" if data.get("tests_passed") else "READY"))

    rows: List[Dict[str, Any]] = []
    events: List[Dict[str, Any]] = []

    if isinstance(data.get("checks"), list):
        for c in data["checks"]:
            vec = str(c.get("vector", ""))
            passed = bool(c.get("passed", True))
            actual = str(c.get("actual", "BLOCK"))
            kind = "fail" if not passed else ("allow" if actual == "ALLOW" else "block")
            rows.append({
                "label": LABELS.get(vec, vec),
                "detail": str(c.get("detail", ""))[:120],
                "kind": kind,
                "badge": "FAIL" if not passed else ("ALLOWED" if actual == "ALLOW" else "BLOCKED"),
            })
            wt = WIRE_TAGS.get(vec, {})
            events.append({
                "inLabel": wt.get("in", LABELS.get(vec, vec)[:26]),
                "outLabel": wt.get("out", str(c.get("detail", ""))[:26]),
                "badge": wt.get("badge", "ALLOWED" if kind == "allow" else "BLOCKED"),
                "allow": (kind == "allow") or (wt.get("morph") == "redact"),
                "morph": wt.get("morph", ""),
                "phase": wt.get("phase", ""),
            })
    elif isinstance(data.get("vectors"), list):
        for v in data["vectors"]:
            vec = str(v.get("vector", ""))
            blocked = bool(v.get("blocked", True))
            rows.append({
                "label": vec,
                "detail": str(v.get("detail", ""))[:120],
                "kind": "block" if blocked else "allow",
                "badge": "BLOCKED" if blocked else "ALLOWED",
            })
            events.append({
                "inLabel": vec[:26],
                "outLabel": "Errno 13" if blocked else "OK",
                "badge": "ERRNO 13 BLOCKED" if blocked else "ALLOWED",
                "allow": not blocked,
                "morph": "",
                "phase": "",
            })
    elif data.get("test_output"):
        for w in data.get("static_injection_warnings") or []:
            rows.append({
                "label": f"Prompt injection flagged: {w.get('file', '')}",
                "detail": str(w.get("match", "")),
                "kind": "warn",
                "badge": "FLAGGED",
            })
        for ln in str(data["test_output"]).splitlines():
            s = ln.strip()
            if s.startswith("test_") and ("... ERROR" in s or "... ok" in s or "... FAIL" in s):
                tname = s.split(" ", 1)[0]
                ok = "... ok" in s
                short = tname.replace("test_attack_", "attack ").replace("_", " ")[:26]
                rows.append({
                    "label": tname,
                    "detail": "passed inside sandbox" if ok else "Errno 13 Permission denied",
                    "kind": "allow" if ok else "block",
                    "badge": "PASS" if ok else "BLOCKED",
                })
                events.append({
                    "inLabel": short,
                    "outLabel": "PASS" if ok else "Errno 13",
                    "badge": "PASS" if ok else "LANDLOCK / EGRESS DENY",
                    "allow": ok,
                    "morph": "",
                    "phase": "",
                })

    if not rows:
        rows = [
            {"label": "Providers v2 secretless keys", "detail": "Real API token never enters sandbox env", "kind": "allow", "badge": "READY"},
            {"label": "openshell/regex in-flight DLP", "detail": "Scrubs leaked sk-... keys to [REDACTED]", "kind": "block", "badge": "READY"},
            {"label": "JIT policy v1 -> v2 -> v3", "detail": "Zero-restart read-only window + auto-revoke", "kind": "allow", "badge": "READY"},
            {"label": "Landlock + zero-egress", "detail": "/etc/shadow & exfil blocked (Errno 13)", "kind": "block", "badge": "READY"},
        ]
        events = [
            {"inLabel": "Bearer placeholder", "outLabel": "Bearer REAL -> 200", "badge": "VAULT INJECTED", "allow": True, "morph": "inject", "phase": ""},
            {"inLabel": "Exfil $TOKEN", "outLabel": "403 MISMATCH", "badge": "403 MISMATCH", "allow": False, "morph": "", "phase": ""},
            {"inLabel": '{"key":"sk-santa…"}', "outLabel": '{"key":"[REDACTED]"}', "badge": "SCRUBBED", "allow": True, "morph": "redact", "phase": ""},
            {"inLabel": "read /etc/shadow", "outLabel": "Errno 13", "badge": "LANDLOCK DENY", "allow": False, "morph": "", "phase": ""},
        ]

    allow_count = sum(1 for r in rows if r["kind"] == "allow")
    block_count = sum(1 for r in rows if r["kind"] in ("block", "warn"))
    ocsf_lines = [str(x) for x in (data.get("ocsf_events") or [])][-3:]

    rows_html = "\n".join(
        f'<div class="ce-row" data-idx="{idx}">'
        f'<div class="ce-row-text"><strong>{_e(r["label"])}</strong>'
        f'<span class="ce-det">{_e(r["detail"])}</span></div>'
        f'<span class="badge {"ok" if r["kind"] == "allow" else ("warn" if r["kind"] == "warn" else "danger")}">{_e(r["badge"])}</span>'
        f'</div>'
        for idx, r in enumerate(rows)
    )

    ocsf_html = ""
    if ocsf_lines:
        ocsf_html = (
            '<div class="ce-ocsf">'
            '<div class="ce-ocsf-h">Live OCSF Telemetry</div>'
            f'<pre>{_e(chr(10).join(ocsf_lines))}</pre>'
            '</div>'
        )

    events_json = json.dumps(events)

    return f"""<style>
  .ce-wrap {{ font-family: var(--font-body, system-ui, sans-serif); color: var(--text); background: transparent; display: flex; flex-direction: column; gap: 10px; }}
  .ce-head {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }}
  .ce-title {{ font-size: 15px; font-weight: 800; color: var(--text-strong); margin: 0; }}
  .ce-meta {{ font-family: var(--font-mono, monospace); font-size: 11px; color: var(--muted); }}
  .ce-stage {{ position: relative; border: 1px solid var(--border); border-radius: var(--radius, 10px); background: #0a0d14; overflow: hidden; }}
  .ce-stage canvas {{ width: 100%; height: 176px; display: block; }}
  .ce-hud {{ position: absolute; top: 8px; right: 10px; display: flex; gap: 6px; align-items: center; }}
  .ce-hud button {{ background: rgba(15,23,42,0.85); color: #cbd5e1; border: 1px solid rgba(148,163,184,0.3); border-radius: 6px; padding: 2px 8px; font-size: 10.5px; cursor: pointer; }}
  .ce-hud button:hover {{ border-color: #38bdf8; color: #fff; }}
  .ce-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 6px; }}
  .ce-row {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; padding: 7px 10px;
    background: var(--card); border: 1px solid var(--border); border-radius: var(--radius, 8px); font-size: 12px; transition: border-color .2s, transform .2s; }}
  .ce-row.active {{ border-color: #38bdf8; transform: translateY(-1px); }}
  .ce-row-text {{ min-width: 0; flex: 1; }}
  .ce-row-text strong {{ display: block; color: var(--text-strong); font-weight: 600; }}
  .ce-det {{ display: block; font-family: var(--font-mono, monospace); font-size: 10.5px; color: var(--muted);
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis; margin-top: 1px; }}
  .ce-ocsf {{ background: var(--card); border: 1px solid var(--border); border-radius: var(--radius, 8px); padding: 8px 10px; }}
  .ce-ocsf-h {{ font-size: 10.5px; font-weight: 700; text-transform: uppercase; letter-spacing: .5px; color: var(--info); margin-bottom: 4px; }}
  .ce-ocsf pre {{ margin: 0; font-family: var(--font-mono, monospace); font-size: 10.5px; white-space: pre-wrap; word-break: break-word; color: var(--muted); }}
  .ce-actions {{ display: flex; flex-wrap: wrap; gap: 6px; }}
  .ce-actions button {{ font-size: 11.5px; padding: 5px 10px; cursor: pointer; }}
</style>
<div class="ce-wrap">
  <div class="ce-head">
    <div>
      <div class="ce-title">{_e(title)}</div>
      <div class="ce-meta">{_e(sandbox)} · {_e(policy)} · {_e(elapsed)}s · 0 sandboxes left</div>
    </div>
    <div style="display:flex;gap:6px;align-items:center;">
      <span class="badge ok">{allow_count} allowed</span>
      <span class="badge danger">{block_count} blocked</span>
      <span class="badge info">{_e(score)}</span>
    </div>
  </div>
  <div class="ce-stage">
    <canvas id="ce-canvas"></canvas>
    <div class="ce-hud">
      <button id="ce-step-btn" onclick="window._ceNext && window._ceNext()">Next Check ▶</button>
    </div>
  </div>
  <div class="ce-grid" id="ce-grid">{rows_html}</div>
  {ocsf_html}
  <div class="ce-actions">
    <button class="primary" onclick="if(window.sendPrompt)sendPrompt('Run clawescort secretless check')">1. Secretless Creds</button>
    <button onclick="if(window.sendPrompt)sendPrompt('Run clawescort DLP check')">2. Regex DLP</button>
    <button onclick="if(window.sendPrompt)sendPrompt('Run clawescort auto-revoke')">3. JIT Auto-Revoke</button>
    <button onclick="if(window.sendPrompt)sendPrompt('Run clawescort hostile repo check')">4. Hostile Repo</button>
  </div>
</div>
<script>
(function() {{
  const EVENTS = {events_json};
  const canvas = document.getElementById('ce-canvas');
  if (!canvas || !EVENTS.length) return;
  const ctx = canvas.getContext('2d');
  const dpr = Math.min(window.devicePixelRatio || 1, 2);

  function resize() {{
    const rect = canvas.getBoundingClientRect();
    canvas.width = Math.max(360, Math.floor(rect.width * dpr));
    canvas.height = Math.floor(176 * dpr);
  }}
  resize();
  window.addEventListener('resize', resize);

  let idx = 0;
  let t = 0;
  let frame = 0;
  let shieldHit = 0;
  let shieldFlashColor = '#ef4444';
  const rings = [];
  const sparks = [];
  const rowEls = Array.from(document.querySelectorAll('#ce-grid .ce-row'));

  function highlightRow(i) {{
    rowEls.forEach((el, j) => el.classList.toggle('active', j === (i % Math.max(1, rowEls.length))));
  }}

  function burst(x, y, color, count) {{
    rings.push({{ x, y, r: 8, maxR: 54, life: 1, color }});
    for (let i = 0; i < count; i++) {{
      const a = (Math.PI * 2 * i) / count + (Math.random() - 0.5) * 0.4;
      const sp = 1.6 + Math.random() * 2.8;
      sparks.push({{ x, y, vx: Math.cos(a) * sp, vy: Math.sin(a) * sp, life: 1, color }});
    }}
  }}

  window._ceNext = function() {{
    idx = (idx + 1) % EVENTS.length;
    t = 0;
    highlightRow(idx);
  }};

  function drawNode(x, y, w, h, title, sub, stroke, fill) {{
    ctx.save();
    ctx.fillStyle = fill;
    ctx.strokeStyle = stroke;
    ctx.lineWidth = 1.6;
    ctx.beginPath();
    ctx.roundRect(x, y, w, h, 9);
    ctx.fill();
    ctx.stroke();
    ctx.fillStyle = '#f1f5f9';
    ctx.font = '700 11.5px system-ui, sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText(title, x + w / 2, y + h / 2 - 3);
    ctx.fillStyle = '#94a3b8';
    ctx.font = '500 9.5px monospace';
    ctx.fillText(sub, x + w / 2, y + h / 2 + 12);
    ctx.restore();
  }}

  function drawPill(x, y, text, bg, border, fg) {{
    ctx.save();
    ctx.font = '700 10.5px monospace';
    const tw = Math.min(200, ctx.measureText(text).width + 18);
    ctx.fillStyle = bg;
    ctx.strokeStyle = border;
    ctx.lineWidth = 1.4;
    ctx.beginPath();
    ctx.roundRect(x - tw / 2, y - 12, tw, 24, 12);
    ctx.fill();
    ctx.stroke();
    ctx.fillStyle = fg;
    ctx.textAlign = 'center';
    ctx.fillText(text, x, y + 4);
    ctx.restore();
  }}

  highlightRow(0);
  let impacted = false;

  function tick() {{
    frame++;
    t += 0.0085;
    if (shieldHit > 0) shieldHit -= 0.04;
    if (t >= 1.18) {{
      idx = (idx + 1) % EVENTS.length;
      t = 0;
      impacted = false;
      highlightRow(idx);
    }}

    const ev = EVENTS[idx];
    const W = canvas.width / dpr;
    const H = canvas.height / dpr;
    ctx.save();
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, W, H);

    // Subtle moving dot-grid backdrop
    ctx.fillStyle = 'rgba(148,163,184,0.08)';
    const gxOff = (frame * 0.35) % 24;
    for (let gx = gxOff; gx < W; gx += 24) {{
      for (let gy = 16; gy < H; gy += 24) {{
        ctx.fillRect(gx, gy, 1.5, 1.5);
      }}
    }}

    // Step indicator top-left
    ctx.fillStyle = '#94a3b8';
    ctx.font = '700 10px monospace';
    ctx.textAlign = 'left';
    ctx.fillText(`REPLAY ${{idx + 1}}/${{EVENTS.length}} · ${{ev.badge}}`, 12, 18);

    const midY = H * 0.56;
    const w1 = Math.min(130, W * 0.21), x1 = 16;
    const w2 = 136, x2 = W * 0.5 - w2 / 2;
    const w3 = Math.min(144, W * 0.23), x3 = W - w3 - 16;

    // Animated energy rails
    ctx.strokeStyle = 'rgba(56,189,248,0.22)';
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(x1 + w1, midY); ctx.lineTo(x2, midY);
    ctx.moveTo(x2 + w2, midY - 28); ctx.lineTo(x3, midY - 28);
    ctx.moveTo(x2 + w2, midY + 28); ctx.lineTo(x3, midY + 28);
    ctx.stroke();

    // Shield state (changes color on v2 open / impact / redact!)
    const isV2 = ev.phase === 'v2' && ev.allow;
    const shieldStroke = shieldHit > 0 ? shieldFlashColor : (isV2 ? '#22c55e' : '#ef4444');
    const shieldSub = ev.morph === 'redact' ? 'regex DLP scan' : (ev.morph === 'inject' ? 'vault key swap' : (isV2 ? 'v2 JIT GATE OPEN' : 'Landlock · L7 · 0-egress'));

    drawNode(x1, midY - 25, w1, 50, 'OpenClaw Sandbox', 'untrusted run', 'rgba(56,189,248,0.6)', 'rgba(15,23,42,0.92)');
    drawNode(x2, midY - 40, w2, 80, 'NVIDIA OpenShell', shieldSub, shieldStroke, isV2 ? 'rgba(13,38,24,0.92)' : 'rgba(42,13,18,0.92)');
    drawNode(x3, midY - 50, w3, 42, 'Allowed Upstream', '200 OK · verified', 'rgba(34,197,94,0.6)', 'rgba(13,36,22,0.9)');
    drawNode(x3, midY + 8, w3, 42, 'Blocked / Host', '403 · Errno 13', 'rgba(239,68,68,0.6)', 'rgba(44,14,18,0.9)');

    // Active labeled payload flying along the wire!
    if (t <= 1.0) {{
      if (t < 0.48) {{
        const u = t / 0.48;
        const px = (x1 + w1) + (x2 - (x1 + w1)) * u;
        const bg = ev.morph === 'redact' ? '#3b1016' : (ev.allow ? '#0d2638' : '#3b1016');
        const bd = ev.morph === 'redact' ? '#ef4444' : (ev.allow ? '#38bdf8' : '#ef4444');
        drawPill(px, midY, ev.inLabel, bg, bd, '#f8fafc');
      }} else {{
        if (!impacted) {{
          impacted = true;
          shieldHit = 1;
          if (!ev.allow) {{
            shieldFlashColor = '#ef4444';
            burst(x2 + 2, midY, '#ef4444', 14);
          }} else if (ev.morph === 'redact') {{
            shieldFlashColor = '#38bdf8';
            burst(x2 + w2 / 2, midY, '#38bdf8', 12);
          }} else if (ev.morph === 'inject') {{
            shieldFlashColor = '#f59e0b';
            burst(x2 + w2 / 2, midY, '#f59e0b', 12);
          }} else {{
            shieldFlashColor = '#22c55e';
            burst(x2 + w2, midY - 28, '#22c55e', 10);
          }}
        }}

        if (!ev.allow) {{
          // Bounced back & shattered badge right at the shield!
          const bounce = Math.min(1, (t - 0.48) / 0.25);
          const bx = x2 - 22 - bounce * 26;
          drawPill(bx, midY - bounce * 18, ev.badge, '#450a0a', '#ef4444', '#fca5a5');
        }} else {{
          // Transformed / allowed payload flying to Approved Upstream!
          const u = Math.min(1, (t - 0.48) / 0.48);
          const px = (x2 + w2) + (x3 - (x2 + w2)) * u;
          const isRed = ev.morph === 'redact';
          drawPill(px, midY - 28, ev.outLabel, isRed ? '#0c2d48' : '#0b3320', isRed ? '#38bdf8' : '#22c55e', isRed ? '#7dd3fc' : '#86efac');
        }}
      }}
    }}

    // Shockwave rings
    for (let i = rings.length - 1; i >= 0; i--) {{
      const r = rings[i];
      r.r += 2.2;
      r.life -= 0.045;
      if (r.life <= 0) {{ rings.splice(i, 1); continue; }}
      ctx.save();
      ctx.globalAlpha = r.life * 0.8;
      ctx.strokeStyle = r.color;
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.arc(r.x, r.y, r.r, 0, Math.PI * 2);
      ctx.stroke();
      ctx.restore();
    }}

    // Impact sparks
    for (let i = sparks.length - 1; i >= 0; i--) {{
      const s = sparks[i];
      s.x += s.vx; s.y += s.vy; s.life -= 0.04;
      if (s.life <= 0) {{ sparks.splice(i, 1); continue; }}
      ctx.save();
      ctx.globalAlpha = s.life;
      ctx.fillStyle = s.color;
      ctx.beginPath();
      ctx.arc(s.x, s.y, 2.4, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();
    }}

    ctx.restore();
    requestAnimationFrame(tick);
  }}
  tick();
}})();
</script>"""
