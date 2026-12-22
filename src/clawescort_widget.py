#!/usr/bin/env python3
"""Generate clean, theme-native 60fps animated HTML5 canvas widgets for OpenClaw `show_widget`.

Reads OpenClaw's live CSS design tokens (--card, --surface, --text-strong, --muted, --border)
so the animation blends natively into both light and dark OpenClaw themes with zero
jarring black boxes and zero overlapping labels. Stdlib only.
"""

from __future__ import annotations

import html
import json
from typing import Any, Dict, List, Optional

LABELS: Dict[str, str] = {
    "env_holds_placeholder_only": "Real key hidden from sandbox",
    "authorized_endpoint_secret_injected": "Real key injected on approved API",
    "crosshost_exfil_blocked": "Stolen key rejected on other host",
    "l7_provider_post_blocked": "Unauthorized POST blocked",
    "wrong_binary_python3_blocked": "Wrong binary (python3) blocked",
    "in_flight_sk_token_redacted": "Leaked sk-... scrubbed to [REDACTED]",
    "ocsf_dlp_finding_emitted": "OCSF security finding logged",
    "v1_strict_egress_blocked": "v1: Outbound blocked (strict)",
    "v2_jit_get_allowed": "v2: Scoped GET allowed (200 OK)",
    "v2_jit_post_blocked": "v2: POST mutation blocked (403)",
    "v2_exfil_domain_blocked": "v2: External exfil blocked",
    "v2_landlock_shadow_blocked": "v2: /etc/shadow blocked (Landlock)",
    "zero_restart_marker_intact": "Same sandbox kept alive (0 restart)",
    "v3_auto_revoked_blocked": "v3: Auto-revoked to 0 egress",
}

WIRE_TAGS: Dict[str, Dict[str, str]] = {
    "env_holds_placeholder_only": {"in": "$TOKEN", "out": "placeholder", "badge": "NO RAW KEY"},
    "authorized_endpoint_secret_injected": {"in": "placeholder", "out": "REAL KEY · 200", "badge": "VAULT INJECTED", "morph": "inject"},
    "crosshost_exfil_blocked": {"in": "exfil $TOKEN", "out": "403 MISMATCH", "badge": "403 MISMATCH"},
    "l7_provider_post_blocked": {"in": "POST /post", "out": "403 DENIED", "badge": "403 L7 DENY"},
    "wrong_binary_python3_blocked": {"in": "python3", "out": "Errno 13", "badge": "WRONG BINARY"},
    "in_flight_sk_token_redacted": {"in": "sk-santa-…", "out": "[REDACTED]", "badge": "SCRUBBED IN FLIGHT", "morph": "redact"},
    "ocsf_dlp_finding_emitted": {"in": "DLP match", "out": "OCSF ALERT", "badge": "OCSF LOGGED"},
    "v1_strict_egress_blocked": {"in": "v1: GET", "out": "BLOCKED", "badge": "v1 LOCKED", "phase": "v1"},
    "v2_jit_get_allowed": {"in": "v2: GET", "out": "200 OK", "badge": "v2 GATE OPEN", "phase": "v2"},
    "v2_jit_post_blocked": {"in": "v2: POST", "out": "403 DENIED", "badge": "v2 POST DENY", "phase": "v2"},
    "v2_exfil_domain_blocked": {"in": "evil-exfil", "out": "BLOCKED", "badge": "EXFIL DENY", "phase": "v2"},
    "v2_landlock_shadow_blocked": {"in": "/etc/shadow", "out": "Errno 13", "badge": "LANDLOCK RO", "phase": "v2"},
    "zero_restart_marker_intact": {"in": "state check", "out": "ALIVE", "badge": "0 RESTART", "phase": "v2"},
    "v3_auto_revoked_blocked": {"in": "v3: GET", "out": "BLOCKED", "badge": "v3 REVOKED", "phase": "v3"},
}


def _e(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def build_widget_html(
    title: str = "clawescort — NVIDIA OpenShell",
    result: Optional[Dict[str, Any]] = None,
) -> str:
    """Return a clean, OpenClaw-theme-native HTML fragment for `show_widget(widget_code=...)`."""
    data = result or {}
    sandbox = str(data.get("sandbox") or "ephemeral")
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
                "detail": str(c.get("detail", ""))[:100],
                "kind": kind,
                "badge": "FAIL" if not passed else ("ALLOWED" if actual == "ALLOW" else "BLOCKED"),
            })
            wt = WIRE_TAGS.get(vec, {})
            events.append({
                "inLabel": wt.get("in", vec[:14]),
                "outLabel": wt.get("out", "OK" if kind == "allow" else "BLOCKED"),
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
                "detail": str(v.get("detail", ""))[:100],
                "kind": "block" if blocked else "allow",
                "badge": "BLOCKED" if blocked else "ALLOWED",
            })
            events.append({
                "inLabel": vec.replace("_", " ")[:14],
                "outLabel": "Errno 13" if blocked else "OK",
                "badge": "ERRNO 13" if blocked else "ALLOWED",
                "allow": not blocked,
                "morph": "",
                "phase": "",
            })
    elif data.get("mode") == "run" or data.get("command"):
        cmd = str(data.get("command", ""))
        passed = bool(data.get("tests_passed"))
        rc = data.get("test_exit_code")
        allow_h = data.get("allow_host")
        out_txt = str(data.get("test_output") or "").strip()
        rows.append({
            "label": f"Command: {cmd[:60]}",
            "detail": (out_txt.splitlines()[0] if out_txt else f"exit={rc}")[:100],
            "kind": "allow" if passed else "block",
            "badge": f"EXIT {rc}" if rc is not None else ("OK" if passed else "BLOCKED"),
        })
        if allow_h:
            rows.append({
                "label": f"JIT window: {allow_h}:443",
                "detail": "Opened read-only for /usr/bin/curl, then auto-revoked",
                "kind": "allow",
                "badge": "AUTO-REVOKED",
            })
        events.append({
            "inLabel": cmd[:14] or "command",
            "outLabel": f"exit {rc}" if rc is not None else "done",
            "badge": f"JIT {allow_h}" if allow_h else ("SANDBOX OK" if passed else "CONTAINED"),
            "allow": passed,
            "morph": "",
            "phase": "v2" if allow_h else "",
        })
    elif data.get("test_output"):
        for w in data.get("static_injection_warnings") or []:
            rows.append({
                "label": f"Injection flagged: {w.get('file', '')}",
                "detail": str(w.get("match", "")),
                "kind": "warn",
                "badge": "FLAGGED",
            })
        for ln in str(data["test_output"]).splitlines():
            s = ln.strip()
            if s.startswith("test_") and ("... ERROR" in s or "... ok" in s or "... FAIL" in s):
                tname = s.split(" ", 1)[0]
                ok = "... ok" in s
                short = tname.replace("test_attack_", "").replace("_", " ")[:14]
                rows.append({
                    "label": tname,
                    "detail": "passed in sandbox" if ok else "Errno 13 Permission denied",
                    "kind": "allow" if ok else "block",
                    "badge": "PASS" if ok else "BLOCKED",
                })
                events.append({
                    "inLabel": short,
                    "outLabel": "PASS" if ok else "Errno 13",
                    "badge": "PASS" if ok else "BLOCKED",
                    "allow": ok,
                    "morph": "",
                    "phase": "",
                })

    if not rows:
        rows = [
            {"label": "Providers v2 secretless keys", "detail": "Real API token never enters sandbox", "kind": "allow", "badge": "READY"},
            {"label": "openshell/regex in-flight DLP", "detail": "Scrubs leaked sk-... to [REDACTED]", "kind": "block", "badge": "READY"},
        ]
        events = [
            {"inLabel": "placeholder", "outLabel": "REAL · 200", "badge": "VAULT INJECTED", "allow": True, "morph": "inject", "phase": ""},
            {"inLabel": "sk-santa-…", "outLabel": "[REDACTED]", "badge": "SCRUBBED", "allow": True, "morph": "redact", "phase": ""},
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
            '<details class="ce-ocsf">'
            f'<summary>OCSF Telemetry ({len(ocsf_lines)} events)</summary>'
            f'<pre>{_e(chr(10).join(ocsf_lines))}</pre>'
            '</details>'
        )

    # Pick a crisp, human-readable "Why OpenShell vs. Plain Docker" contrast for this exact run
    pol_str = str(data.get("policy") or "").lower()
    if "provider" in pol_str or "secretless" in title.lower():
        why_docker = "Plain Docker: real API key sits in container env (stealable via printenv/curl)."
        why_os = "NVIDIA OpenShell: sandbox only sees placeholder; real key injected outside container."
    elif "regex" in pol_str or data.get("mode") == "dlp":
        why_docker = "Plain Docker: leaked sk-... key in an allowed POST leaves the host untouched."
        why_os = "NVIDIA OpenShell: openshell/regex scrubs sk-... to [REDACTED] mid-air + logs OCSF."
    elif "v3" in pol_str or data.get("allow_host"):
        why_docker = "Plain Docker: changing network rules requires stopping and recreating the container."
        why_os = "NVIDIA OpenShell: live v1 -> v2 -> v3 policy flip & auto-revoke with zero restart."
    else:
        why_docker = "Plain Docker: broad container egress & writable root unless hand-hardened."
        why_os = "NVIDIA OpenShell: Landlock read-only root + 0 outbound egress + auto-destroyed."

    why_html = (
        '<div class="ce-why">'
        f'<span><strong>Without OpenShell:</strong> {_e(why_docker)}</span>'
        f'<span><strong>With OpenShell:</strong> {_e(why_os)}</span>'
        '</div>'
    )

    events_json = (
        json.dumps(events, ensure_ascii=True)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )

    return f"""<style>
  .ce-wrap {{ font-family: var(--font-body, system-ui, sans-serif); color: var(--text); background: transparent; display: flex; flex-direction: column; gap: 10px; }}
  .ce-head {{ display: flex; justify-content: space-between; align-items: baseline; gap: 10px; flex-wrap: wrap; }}
  .ce-title {{ font-size: 15px; font-weight: 700; color: var(--text-strong); letter-spacing: -.2px; }}
  .ce-meta {{ font-family: var(--font-mono, monospace); font-size: 11px; color: var(--muted); }}
  .ce-stage {{ position: relative; border: 1px solid var(--border); border-radius: var(--radius, 12px); background: var(--card); overflow: hidden; }}
  .ce-stage-bar {{ display: flex; justify-content: space-between; align-items: center; padding: 8px 12px 0; font-size: 11px; }}
  .ce-step-lbl {{ font-family: var(--font-mono, monospace); font-weight: 600; color: var(--muted); }}
  .ce-step-btn {{ font-size: 11px; padding: 2px 8px; border-radius: 6px; cursor: pointer; }}
  .ce-stage canvas {{ width: 100%; height: 148px; display: block; }}
  .ce-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 6px; }}
  .ce-row {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; padding: 8px 10px;
    background: var(--card); border: 1px solid var(--border); border-radius: var(--radius, 8px); font-size: 12px; transition: border-color .2s; }}
  .ce-row.active {{ border-color: var(--accent, #c62828); }}
  .ce-row-text {{ min-width: 0; flex: 1; }}
  .ce-row-text strong {{ display: block; color: var(--text-strong); font-weight: 600; }}
  .ce-det {{ display: block; font-family: var(--font-mono, monospace); font-size: 10.5px; color: var(--muted);
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis; margin-top: 1px; }}
  .ce-ocsf {{ background: var(--card); border: 1px solid var(--border); border-radius: var(--radius, 8px); padding: 7px 10px; font-size: 11.5px; }}
  .ce-why {{ display: grid; grid-template-columns: 1fr 1fr; gap: 6px; font-size: 11px; color: var(--muted);
    background: var(--card); border: 1px solid var(--border); border-radius: var(--radius, 8px); padding: 7px 10px; }}
  .ce-why strong {{ color: var(--text-strong); }}
  .ce-ocsf summary {{ cursor: pointer; font-weight: 600; color: var(--muted); }}
  .ce-ocsf pre {{ margin: 6px 0 0; font-family: var(--font-mono, monospace); font-size: 10.5px; white-space: pre-wrap; word-break: break-word; color: var(--muted); }}
  .ce-actions {{ display: flex; flex-wrap: wrap; gap: 6px; }}
  .ce-actions button {{ font-size: 11.5px; padding: 5px 11px; cursor: pointer; }}
</style>
<div class="ce-wrap">
  <div class="ce-head">
    <div>
      <span class="ce-title">{_e(title)}</span>
      <span class="ce-meta"> · {_e(sandbox)} · {_e(elapsed)}s · 0 left</span>
    </div>
    <div style="display:flex;gap:6px;align-items:center;">
      <span class="badge ok">{allow_count} allowed</span>
      <span class="badge danger">{block_count} blocked</span>
      <span class="badge info">{_e(score)}</span>
    </div>
  </div>
  <div class="ce-stage">
    <div class="ce-stage-bar">
      <span class="ce-step-lbl" id="ce-step-lbl">READY</span>
      <button class="ce-step-btn" onclick="window._ceNext && window._ceNext()">Next ▶</button>
    </div>
    <canvas id="ce-canvas"></canvas>
  </div>
  <div class="ce-grid" id="ce-grid">{rows_html}</div>
  {why_html}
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
  const stepLbl = document.getElementById('ce-step-lbl');
  if (!canvas || !EVENTS.length) return;
  const ctx = canvas.getContext('2d');
  const dpr = Math.min(window.devicePixelRatio || 1, 2);

  function cssVar(name, fallback) {{
    const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return v || fallback;
  }}

  function resize() {{
    const rect = canvas.getBoundingClientRect();
    canvas.width = Math.max(360, Math.floor(rect.width * dpr));
    canvas.height = Math.floor(148 * dpr);
  }}
  resize();
  window.addEventListener('resize', resize);

  let idx = 0, t = 0, impacted = false, shieldPulse = 0, flashCol = '#dc2626';
  const rings = [], sparks = [];
  const rowEls = Array.from(document.querySelectorAll('#ce-grid .ce-row'));

  function syncUI() {{
    const ev = EVENTS[idx];
    if (stepLbl) stepLbl.textContent = `${{idx + 1}}/${{EVENTS.length}} · ${{ev.badge}}`;
    rowEls.forEach((el, j) => el.classList.toggle('active', j === (idx % Math.max(1, rowEls.length))));
  }}

  function burst(x, y, color) {{
    rings.push({{ x, y, r: 10, life: 1, color }});
    for (let i = 0; i < 10; i++) {{
      const a = (Math.PI * 2 * i) / 10;
      const sp = 1.4 + Math.random() * 1.8;
      sparks.push({{ x, y, vx: Math.cos(a) * sp, vy: Math.sin(a) * sp, life: 1, color }});
    }}
  }}

  window._ceNext = function() {{
    idx = (idx + 1) % EVENTS.length;
    t = 0; impacted = false;
    syncUI();
  }};

  function drawShield(cx, cy, stroke, fill, label, sub) {{
    ctx.save();
    ctx.beginPath();
    ctx.moveTo(cx, cy - 34);
    ctx.lineTo(cx + 30, cy - 22);
    ctx.lineTo(cx + 26, cy + 8);
    ctx.quadraticCurveTo(cx, cy + 34, cx, cy + 34);
    ctx.quadraticCurveTo(cx, cy + 34, cx - 26, cy + 8);
    ctx.lineTo(cx - 30, cy - 22);
    ctx.closePath();
    ctx.fillStyle = fill;
    ctx.strokeStyle = stroke;
    ctx.lineWidth = 2;
    ctx.fill();
    ctx.stroke();
    ctx.fillStyle = stroke;
    ctx.font = '800 10px system-ui, sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText(label, cx, cy + 1);
    ctx.fillStyle = cssVar('--muted', '#64748b');
    ctx.font = '600 9px monospace';
    ctx.fillText(sub, cx, cy + 48);
    ctx.restore();
  }}

  function drawChip(x, y, w, h, title, sub, stroke, fill, fg) {{
    ctx.save();
    ctx.fillStyle = fill;
    ctx.strokeStyle = stroke;
    ctx.lineWidth = 1.4;
    ctx.beginPath();
    ctx.roundRect(x, y, w, h, 10);
    ctx.fill();
    ctx.stroke();
    ctx.fillStyle = fg;
    ctx.font = '700 11px system-ui, sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText(title, x + w / 2, y + h / 2 - 2);
    ctx.fillStyle = cssVar('--muted', '#64748b');
    ctx.font = '500 9px monospace';
    ctx.fillText(sub, x + w / 2, y + h / 2 + 11);
    ctx.restore();
  }}

  function drawPacket(x, y, text, fill, stroke, fg) {{
    ctx.save();
    ctx.font = '700 10px monospace';
    const tw = Math.min(118, ctx.measureText(text).width + 16);
    ctx.fillStyle = fill;
    ctx.strokeStyle = stroke;
    ctx.lineWidth = 1.4;
    ctx.beginPath();
    ctx.roundRect(x - tw / 2, y - 11, tw, 22, 11);
    ctx.fill();
    ctx.stroke();
    ctx.fillStyle = fg;
    ctx.textAlign = 'center';
    ctx.fillText(text, x, y + 3.5);
    ctx.restore();
  }}

  syncUI();

  function tick() {{
    t += 0.008;
    if (shieldPulse > 0) shieldPulse -= 0.04;
    if (t >= 1.18) {{
      idx = (idx + 1) % EVENTS.length;
      t = 0; impacted = false;
      syncUI();
    }}

    const ev = EVENTS[idx];
    const W = canvas.width / dpr;
    const H = canvas.height / dpr;
    const fg = cssVar('--text-strong', '#1e293b');
    const surf = cssVar('--surface', '#f8fafc');
    const border = cssVar('--border', '#cbd5e1');
    const okCol = '#16a34a';
    const badCol = '#dc2626';
    const infoCol = '#0284c7';

    ctx.save();
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, W, H);

    const midY = H * 0.48;
    const nw = 104, nh = 42;
    const xLeft = 18;
    const cx = W * 0.5;
    const xRight = W - nw - 18;

    // Clean crisp rails (ample room so packet NEVER overlaps nodes)
    ctx.strokeStyle = border;
    ctx.lineWidth = 1.8;
    ctx.beginPath();
    ctx.moveTo(xLeft + nw, midY); ctx.lineTo(cx - 32, midY);
    ctx.moveTo(cx + 32, midY - 14); ctx.lineTo(xRight, midY - 24);
    ctx.moveTo(cx + 32, midY + 14); ctx.lineTo(xRight, midY + 24);
    ctx.stroke();

    const isV2 = ev.phase === 'v2' && ev.allow;
    const shStroke = shieldPulse > 0 ? flashCol : (isV2 ? okCol : badCol);
    const shSub = ev.morph === 'redact' ? 'regex DLP' : (ev.morph === 'inject' ? 'vault swap' : (isV2 ? 'v2 open' : 'OpenShell'));

    drawChip(xLeft, midY - nh / 2, nw, nh, 'Sandbox', 'untrusted', border, surf, fg);
    drawShield(cx, midY, shStroke, surf, 'SHIELD', shSub);
    drawChip(xRight, midY - 46, nw, 38, 'Allowed', '200 OK', 'rgba(22,163,74,0.45)', surf, okCol);
    drawChip(xRight, midY + 8, nw, 38, 'Blocked', '403 / E13', 'rgba(220,38,38,0.45)', surf, badCol);

    // Flying payload strictly on the rail between nodes
    const rail1Start = xLeft + nw + 18;
    const rail1End = cx - 44;
    const rail2Start = cx + 44;
    const rail2End = xRight - 18;

    if (t <= 1.0) {{
      if (t < 0.46) {{
        const u = t / 0.46;
        const px = rail1Start + (rail1End - rail1Start) * u;
        const col = ev.morph === 'redact' ? badCol : (ev.allow ? infoCol : badCol);
        drawPacket(px, midY, ev.inLabel, surf, col, col);
      }} else {{
        if (!impacted) {{
          impacted = true;
          shieldPulse = 1;
          flashCol = !ev.allow ? badCol : (ev.morph === 'redact' ? infoCol : okCol);
          burst(cx, midY, flashCol);
        }}
        if (!ev.allow) {{
          const u = Math.min(1, (t - 0.46) / 0.25);
          const bx = rail1End - u * 18;
          drawPacket(bx, midY - u * 22, ev.outLabel, surf, badCol, badCol);
        }} else {{
          const u = Math.min(1, (t - 0.46) / 0.48);
          const px = rail2Start + (rail2End - rail2Start) * u;
          const py = (midY - 14) + (-10) * u;
          const col = ev.morph === 'redact' ? infoCol : okCol;
          drawPacket(px, py, ev.outLabel, surf, col, col);
        }}
      }}
    }}

    for (let i = rings.length - 1; i >= 0; i--) {{
      const r = rings[i];
      r.r += 1.8; r.life -= 0.045;
      if (r.life <= 0) {{ rings.splice(i, 1); continue; }}
      ctx.save(); ctx.globalAlpha = r.life * 0.6; ctx.strokeStyle = r.color; ctx.lineWidth = 2;
      ctx.beginPath(); ctx.arc(r.x, r.y, r.r, 0, Math.PI * 2); ctx.stroke(); ctx.restore();
    }}
    for (let i = sparks.length - 1; i >= 0; i--) {{
      const s = sparks[i];
      s.x += s.vx; s.y += s.vy; s.life -= 0.045;
      if (s.life <= 0) {{ sparks.splice(i, 1); continue; }}
      ctx.save(); ctx.globalAlpha = s.life; ctx.fillStyle = s.color;
      ctx.beginPath(); ctx.arc(s.x, s.y, 2, 0, Math.PI * 2); ctx.fill(); ctx.restore();
    }}

    ctx.restore();
    requestAnimationFrame(tick);
  }}
  tick();
}})();
</script>"""
