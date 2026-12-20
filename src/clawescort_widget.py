#!/usr/bin/env python3
"""Generate self-contained animated HTML widgets for OpenClaw's native `show_widget` tool.

Follows OpenClaw's widget design-token contract (--card, --text, --muted, --border,
--ok, --warn, --danger, --info, --accent-fill, --font-mono, --radius), transparent
host background, retina 60fps HTML5 <canvas> shield animation, and interactive
`sendPrompt(...)` action buttons. Stdlib only.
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
    if isinstance(data.get("checks"), list):
        for c in data["checks"]:
            vec = str(c.get("vector", ""))
            passed = bool(c.get("passed", True))
            actual = str(c.get("actual", "BLOCK"))
            rows.append({
                "label": LABELS.get(vec, vec),
                "detail": str(c.get("detail", ""))[:120],
                "kind": "fail" if not passed else ("allow" if actual == "ALLOW" else "block"),
                "badge": "FAIL" if not passed else ("ALLOWED" if actual == "ALLOW" else "BLOCKED"),
            })
    elif isinstance(data.get("vectors"), list):
        for v in data["vectors"]:
            blocked = bool(v.get("blocked", True))
            rows.append({
                "label": str(v.get("vector", "")),
                "detail": str(v.get("detail", ""))[:120],
                "kind": "block" if blocked else "allow",
                "badge": "BLOCKED" if blocked else "ALLOWED",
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
                rows.append({
                    "label": tname,
                    "detail": "passed inside sandbox" if ok else "Errno 13 Permission denied",
                    "kind": "allow" if ok else "block",
                    "badge": "PASS" if ok else "BLOCKED",
                })

    if not rows:
        rows = [
            {"label": "Providers v2 secretless keys", "detail": "Real API token never enters sandbox env", "kind": "allow", "badge": "READY"},
            {"label": "openshell/regex in-flight DLP", "detail": "Scrubs leaked sk-... keys to [REDACTED]", "kind": "block", "badge": "READY"},
            {"label": "JIT policy v1 -> v2 -> v3", "detail": "Zero-restart read-only window + auto-revoke", "kind": "allow", "badge": "READY"},
            {"label": "Landlock + zero-egress", "detail": "/etc/shadow & exfil blocked (Errno 13)", "kind": "block", "badge": "READY"},
        ]

    allow_count = sum(1 for r in rows if r["kind"] == "allow")
    block_count = sum(1 for r in rows if r["kind"] in ("block", "warn"))
    ocsf_lines = [str(x) for x in (data.get("ocsf_events") or [])][-3:]

    rows_html = "\n".join(
        f'<div class="ce-row">'
        f'<div class="ce-row-text"><strong>{_e(r["label"])}</strong>'
        f'<span class="ce-det">{_e(r["detail"])}</span></div>'
        f'<span class="badge {"ok" if r["kind"] == "allow" else ("warn" if r["kind"] == "warn" else "danger")}">{_e(r["badge"])}</span>'
        f'</div>'
        for r in rows
    )

    ocsf_html = ""
    if ocsf_lines:
        ocsf_html = (
            '<div class="ce-ocsf">'
            '<div class="ce-ocsf-h">OCSF Telemetry</div>'
            f'<pre>{_e(chr(10).join(ocsf_lines))}</pre>'
            '</div>'
        )

    cfg_json = json.dumps({"allow": max(1, allow_count), "block": max(1, block_count)})

    return f"""<style>
  .ce-wrap {{ font-family: var(--font-body, system-ui, sans-serif); color: var(--text); background: transparent; display: flex; flex-direction: column; gap: 10px; }}
  .ce-head {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }}
  .ce-title {{ font-size: 15px; font-weight: 800; color: var(--text-strong); margin: 0; }}
  .ce-meta {{ font-family: var(--font-mono, monospace); font-size: 11px; color: var(--muted); }}
  .ce-stage {{ position: relative; border: 1px solid var(--border); border-radius: var(--radius, 10px); background: var(--card); overflow: hidden; }}
  .ce-stage canvas {{ width: 100%; height: 132px; display: block; }}
  .ce-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 6px; }}
  .ce-row {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; padding: 7px 10px;
    background: var(--card); border: 1px solid var(--border); border-radius: var(--radius, 8px); font-size: 12px; }}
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
  <div class="ce-stage"><canvas id="ce-canvas"></canvas></div>
  <div class="ce-grid">{rows_html}</div>
  {ocsf_html}
  <div class="ce-actions">
    <button class="primary" onclick="if(window.sendPrompt)sendPrompt('Run escort_secretless_proof and show the live clawescort widget')">1. Secretless Creds</button>
    <button onclick="if(window.sendPrompt)sendPrompt('Run escort_dlp_redaction_proof and update the clawescort widget')">2. Regex DLP</button>
    <button onclick="if(window.sendPrompt)sendPrompt('Run escort_autonomous_hotreload and update the clawescort widget')">3. JIT Auto-Revoke</button>
    <button onclick="if(window.sendPrompt)sendPrompt('Run escort_defend_supplychain_attack and update the clawescort widget')">4. Hostile Repo</button>
  </div>
</div>
<script>
(function() {{
  const cfg = {cfg_json};
  const canvas = document.getElementById('ce-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const dpr = Math.min(window.devicePixelRatio || 1, 2);

  function resize() {{
    const rect = canvas.getBoundingClientRect();
    canvas.width = Math.max(300, Math.floor(rect.width * dpr));
    canvas.height = Math.floor(132 * dpr);
  }}
  resize();
  window.addEventListener('resize', resize);

  const packets = [];
  const sparks = [];
  let frame = 0;

  function spawn() {{
    const isAllow = Math.random() < (cfg.allow / (cfg.allow + cfg.block + 0.5));
    packets.push({{
      t: 0,
      speed: 0.011 + Math.random() * 0.006,
      allow: isAllow,
      lane: isAllow ? -26 : 26,
      dead: false,
    }});
  }}

  function burst(x, y, color) {{
    for (let i = 0; i < 8; i++) {{
      const a = (Math.PI * 2 * i) / 8 + Math.random() * 0.4;
      const sp = 1.2 + Math.random() * 2.0;
      sparks.push({{ x, y, vx: Math.cos(a) * sp, vy: Math.sin(a) * sp, life: 1, color }});
    }}
  }}

  function drawBox(x, y, w, h, title, sub, stroke, fill) {{
    ctx.save();
    ctx.fillStyle = fill;
    ctx.strokeStyle = stroke;
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.roundRect(x, y, w, h, 8);
    ctx.fill();
    ctx.stroke();
    ctx.fillStyle = '#eef2f7';
    ctx.font = '700 11px system-ui, sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText(title, x + w / 2, y + h / 2 - 2);
    ctx.fillStyle = '#94a3b8';
    ctx.font = '500 9.5px monospace';
    ctx.fillText(sub, x + w / 2, y + h / 2 + 12);
    ctx.restore();
  }}

  function tick() {{
    frame++;
    if (frame % 26 === 0 && packets.length < 10) spawn();
    const W = canvas.width / dpr;
    const H = canvas.height / dpr;
    ctx.save();
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, W, H);

    const midY = H / 2;
    const x1 = 14, w1 = Math.min(126, W * 0.21);
    const x2 = W * 0.5 - 64, w2 = 128;
    const x3 = W - Math.min(134, W * 0.22) - 14, w3 = Math.min(134, W * 0.22);

    // Clean connector rails
    ctx.strokeStyle = 'rgba(148,163,184,0.22)';
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(x1 + w1, midY); ctx.lineTo(x2, midY);
    ctx.moveTo(x2 + w2, midY - 26); ctx.lineTo(x3, midY - 26);
    ctx.moveTo(x2 + w2, midY + 26); ctx.lineTo(x3, midY + 26);
    ctx.stroke();

    // Shield pulse
    const pulse = 0.25 + 0.15 * Math.sin(frame * 0.08);
    drawBox(x1, midY - 24, w1, 48, 'OpenClaw', 'ephemeral sandbox', 'rgba(56,189,248,0.5)', 'rgba(15,23,42,0.85)');
    drawBox(x2, midY - 38, w2, 76, 'OpenShell Shield', 'Creds · DLP · L7', 'rgba(239,68,68,' + (0.55 + pulse) + ')', 'rgba(42,13,18,0.88)');
    drawBox(x3, midY - 48, w3, 40, 'Allowed API', '200 OK · injected', 'rgba(34,197,94,0.55)', 'rgba(15,38,24,0.85)');
    drawBox(x3, midY + 8, w3, 40, 'Blocked Attack', '403 · Errno 13', 'rgba(239,68,68,0.55)', 'rgba(42,15,18,0.85)');

    // Update packets
    for (let i = packets.length - 1; i >= 0; i--) {{
      const p = packets[i];
      p.t += p.speed;
      let px, py;
      if (p.t < 0.45) {{
        const u = p.t / 0.45;
        px = (x1 + w1) + (x2 - (x1 + w1)) * u;
        py = midY;
      }} else if (!p.allow) {{
        burst(x2 + 2, midY, '#ef4444');
        packets.splice(i, 1);
        continue;
      }} else {{
        const u = (p.t - 0.45) / 0.55;
        px = (x2 + w2) + (x3 - (x2 + w2)) * u;
        py = midY - 26;
      }}
      if (p.t >= 1) {{
        burst(x3, midY - 26, '#22c55e');
        packets.splice(i, 1);
        continue;
      }}
      ctx.fillStyle = p.allow ? '#22c55e' : '#ef4444';
      ctx.beginPath();
      ctx.arc(px, py, 4.5, 0, Math.PI * 2);
      ctx.fill();
    }}

    // Update sparks
    for (let i = sparks.length - 1; i >= 0; i--) {{
      const s = sparks[i];
      s.x += s.vx; s.y += s.vy; s.life -= 0.045;
      if (s.life <= 0) {{ sparks.splice(i, 1); continue; }}
      ctx.globalAlpha = s.life;
      ctx.fillStyle = s.color;
      ctx.beginPath();
      ctx.arc(s.x, s.y, 2.2, 0, Math.PI * 2);
      ctx.fill();
    }}
    ctx.globalAlpha = 1;
    ctx.restore();
    requestAnimationFrame(tick);
  }}
  spawn();
  tick();
}})();
</script>"""
