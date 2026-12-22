#!/usr/bin/env python3
"""Generate clean, theme-native, zero-scrollbar HTML/CSS/JS widgets for OpenClaw `show_widget`.

Provides 3 Homelab Caretaker + NVIDIA OpenShell widget builders:
  1. `build_homelab_status_widget(status: dict) -> str`
  2. `build_triage_widget(triage: dict) -> str`
  3. `build_gauntlet_widget(gauntlet: dict) -> str`

Reads OpenClaw's live CSS design tokens (`--card`, `--surface`, `--text-strong`,
`--muted`, `--border`, `--ok`, `--danger`) with sensible fallbacks so every widget
adapts cleanly to both dark and light themes with zero external CDN/font dependencies.
Stdlib only.
"""

from __future__ import annotations

import html
import json
from typing import Any, Dict, List, Tuple


def _e(val: Any) -> str:
    """HTML-escape any value safely for both text and attribute contexts."""
    return html.escape("" if val is None else str(val), quote=True)


def _safe_json(obj: Any) -> str:
    """Serialize JSON safely for inline <script> blocks (prevents </script> breakout)."""
    return (
        json.dumps(obj, ensure_ascii=True)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


def _truncate_words(text: str, max_len: int = 240) -> str:
    """Truncate text cleanly at a word boundary with '…' (never mid-word)."""
    s = " ".join(str(text or "").split())
    if len(s) <= max_len:
        return s
    cut = s[: max(1, max_len - 1)]
    if " " in cut:
        cut = cut.rsplit(" ", 1)[0]
    return cut.rstrip(",;:- ") + "…"


def _count_ocsf(val: Any) -> int:
    if isinstance(val, int) and not isinstance(val, bool):
        return max(0, val)
    if isinstance(val, (list, tuple)):
        return len(val)
    try:
        return max(0, int(val))
    except (TypeError, ValueError):
        return 0


def _sev_class(severity: str) -> str:
    s = severity.strip().lower()
    if s in ("critical", "crit", "high", "danger", "error", "fail"):
        return "danger"
    if s in ("warn", "warning", "medium", "moderate"):
        return "warn"
    if s in ("ok", "healthy", "pass", "low", "resolved"):
        return "ok"
    return "info"


def _status_pill(status: Dict[str, Any], crit_count: int, warn_count: int) -> Tuple[str, str]:
    raw = str(status.get("overall_status") or status.get("status") or "").strip().upper()
    if raw in ("CRITICAL", "CRIT", "DANGER", "ERROR"):
        return "CRITICAL", "danger"
    if raw in ("WARN", "WARNING", "DEGRADED"):
        return "WARN", "warn"
    if raw in ("HEALTHY", "OK", "GOOD", "NOMINAL"):
        return "HEALTHY", "ok"
    if crit_count > 0:
        return "CRITICAL", "danger"
    if warn_count > 0:
        return "WARN", "warn"
    return "HEALTHY", "ok"


def _fmt_devices_kpi(status: Dict[str, Any]) -> str:
    if "devices_online" in status and "devices_total" in status:
        return f'{status["devices_online"]}/{status["devices_total"]}'
    kpis = status.get("kpis") if isinstance(status.get("kpis"), dict) else {}
    if "devices" in kpis:
        return str(kpis["devices"])
    dev = status.get("devices")
    if isinstance(dev, list):
        return str(len(dev))
    if isinstance(dev, dict):
        online = dev.get("online", dev.get("up"))
        total = dev.get("total", dev.get("count"))
        if online is not None and total is not None:
            return f"{online}/{total}"
        if total is not None:
            return str(total)
    if dev is not None:
        return str(dev)
    return "0"


def _fmt_backups_kpi(status: Dict[str, Any]) -> str:
    if "backups_ok" in status and "backups_total" in status:
        return f'{status["backups_ok"]}/{status["backups_total"]}'
    kpis = status.get("kpis") if isinstance(status.get("kpis"), dict) else {}
    if "backups" in kpis:
        return str(kpis["backups"])
    b = status.get("backups")
    if isinstance(b, dict):
        ok = b.get("ok", b.get("healthy"))
        total = b.get("total", b.get("count"))
        if ok is not None and total is not None:
            return f"{ok}/{total}"
        if "status" in b:
            return str(b["status"])
    if b is not None:
        return str(b)
    if status.get("backups_status") is not None:
        return str(status["backups_status"])
    return "OK"


_SHARED_CSS = """
  .hl-wrap {
    font-family: var(--font-body, system-ui, -apple-system, sans-serif);
    color: var(--text, #334155);
    background: transparent;
    display: flex;
    flex-direction: column;
    gap: 8px;
    overflow: hidden;
    box-sizing: border-box;
  }
  .hl-wrap *, .hl-wrap *::before, .hl-wrap *::after { box-sizing: border-box; }
  .hl-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .hl-head-left {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    flex: 1;
  }
  .hl-title {
    font-size: 14.5px;
    font-weight: 700;
    color: var(--text-strong, #0f172a);
    letter-spacing: -0.2px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .hl-pills {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
    flex-shrink: 0;
  }
  .hl-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-family: var(--font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.3px;
    padding: 2px 7px;
    border-radius: 999px;
    border: 1px solid var(--border, #cbd5e1);
    background: var(--surface, #f8fafc);
    color: var(--muted, #64748b);
    white-space: nowrap;
    line-height: 1.4;
  }
  .hl-pill.ok {
    color: var(--ok, #16a34a);
    border-color: color-mix(in srgb, var(--ok, #16a34a) 40%, var(--border, #cbd5e1));
    background: color-mix(in srgb, var(--ok, #16a34a) 12%, var(--surface, #f8fafc));
  }
  .hl-pill.warn {
    color: var(--warn, #d97706);
    border-color: color-mix(in srgb, var(--warn, #d97706) 40%, var(--border, #cbd5e1));
    background: color-mix(in srgb, var(--warn, #d97706) 12%, var(--surface, #f8fafc));
  }
  .hl-pill.danger {
    color: var(--danger, #dc2626);
    border-color: color-mix(in srgb, var(--danger, #dc2626) 40%, var(--border, #cbd5e1));
    background: color-mix(in srgb, var(--danger, #dc2626) 12%, var(--surface, #f8fafc));
  }
  .hl-pill.info {
    color: var(--info, #0284c7);
    border-color: color-mix(in srgb, var(--info, #0284c7) 40%, var(--border, #cbd5e1));
    background: color-mix(in srgb, var(--info, #0284c7) 12%, var(--surface, #f8fafc));
  }
  .hl-pill.privacy {
    color: var(--muted, #64748b);
    border-style: dashed;
  }
  .hl-card {
    background: var(--card, #ffffff);
    border: 1px solid var(--border, #cbd5e1);
    border-radius: var(--radius, 10px);
    overflow: hidden;
  }
  .hl-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    align-items: center;
  }
  .hl-btn {
    appearance: none;
    font-family: var(--font-body, system-ui, -apple-system, sans-serif);
    font-size: 11.5px;
    font-weight: 600;
    padding: 5px 10px;
    border-radius: 7px;
    border: 1px solid var(--border, #cbd5e1);
    background: var(--card, #ffffff);
    color: var(--text-strong, #0f172a);
    cursor: pointer;
    line-height: 1.25;
    transition: border-color 0.15s, background 0.15s;
  }
  .hl-btn:hover {
    border-color: var(--text-strong, #0f172a);
    background: var(--surface, #f8fafc);
  }
  .hl-btn.primary {
    border-color: var(--ok, #16a34a);
    background: color-mix(in srgb, var(--ok, #16a34a) 14%, var(--card, #ffffff));
    color: var(--ok, #16a34a);
  }
  .hl-btn.primary:hover {
    background: color-mix(in srgb, var(--ok, #16a34a) 22%, var(--card, #ffffff));
  }
"""


def build_homelab_status_widget(status: Dict[str, Any]) -> str:
    """Return a compact, theme-native Homelab Caretaker status card for `show_widget`."""
    data = status if isinstance(status, dict) else {}
    alerts_raw = data.get("alerts") if isinstance(data.get("alerts"), list) else []
    top_alerts = alerts_raw[:5]

    crit_default = sum(
        1 for a in alerts_raw
        if isinstance(a, dict) and _sev_class(str(a.get("severity", ""))) == "danger"
    )
    warn_default = sum(
        1 for a in alerts_raw
        if isinstance(a, dict) and _sev_class(str(a.get("severity", ""))) == "warn"
    )

    kpis = data.get("kpis") if isinstance(data.get("kpis"), dict) else {}
    crit_count = int(data.get("critical_count", data.get("critical", kpis.get("critical", crit_default))) or 0)
    warn_count = int(data.get("warning_count", data.get("warnings", kpis.get("warnings", warn_default))) or 0)

    overall_label, overall_cls = _status_pill(data, crit_count, warn_count)
    provider = str(data.get("provider") or "linux").strip().lower()
    if provider not in ("lmice", "linux"):
        provider = provider or "linux"
    anonymized = bool(data.get("anonymized", False))

    devices_val = _fmt_devices_kpi(data)
    backups_val = _fmt_backups_kpi(data)

    privacy_pill = '<span class="hl-pill privacy">PRIVACY MODE</span>' if anonymized else ""

    anon_suffix = " with anonymize=true" if anonymized else ""

    alert_rows: List[str] = []
    top_alert_id = ""
    for idx, raw_alert in enumerate(top_alerts):
        if not isinstance(raw_alert, dict):
            continue
        aid = str(raw_alert.get("id") or f"alert-{idx + 1}")
        if not top_alert_id:
            top_alert_id = aid
        sev = str(raw_alert.get("severity") or "info")
        sev_cls = _sev_class(sev)
        cat = str(raw_alert.get("category") or "SERVICE").strip().upper()
        title = str(raw_alert.get("title") or "Untitled alert")
        triage_prompt = f"Triage homelab alert {aid} in OpenShell{anon_suffix}"
        alert_rows.append(
            '<div class="hl-alert-row">'
            f'<span class="hl-dot {sev_cls}" title="{_e(sev)}"></span>'
            f'<span class="hl-cat">{_e(cat)}</span>'
            f'<span class="hl-alert-title" title="{_e(title)}">{_e(title)}</span>'
            f'<button type="button" class="hl-triage-btn" data-prompt="{_e(triage_prompt)}" '
            'onclick="if(window.sendPrompt)sendPrompt(this.dataset.prompt)">Triage</button>'
            '</div>'
        )

    if alert_rows:
        alerts_body = "\n".join(alert_rows)
    else:
        alerts_body = '<div class="hl-empty">All systems nominal — no active alerts.</div>'

    triage_top_prompt = (
        f"Triage homelab alert {top_alert_id} in OpenShell{anon_suffix}"
        if top_alert_id
        else f"Triage top homelab alert in OpenShell{anon_suffix}"
    )
    gauntlet_prompt = "Run Naughty Elf Gauntlet in OpenShell"
    next_anon = "false" if anonymized else "true"
    toggle_privacy_prompt = f"Show homelab status with anonymize={next_anon}"

    crit_tone = "danger" if crit_count > 0 else "ok"
    warn_tone = "warn" if warn_count > 0 else "ok"

    return f"""<style>{_SHARED_CSS}
  .hl-kpis {{
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 6px;
  }}
  .hl-kpi {{
    background: var(--card, #ffffff);
    border: 1px solid var(--border, #cbd5e1);
    border-radius: var(--radius, 9px);
    padding: 7px 9px;
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }}
  .hl-kpi-lbl {{
    font-size: 10px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.4px;
    color: var(--muted, #64748b);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }}
  .hl-kpi-val {{
    font-family: var(--font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
    font-size: 16px;
    font-weight: 700;
    color: var(--text-strong, #0f172a);
    line-height: 1.2;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }}
  .hl-kpi-val.danger {{ color: var(--danger, #dc2626); }}
  .hl-kpi-val.warn {{ color: var(--warn, #d97706); }}
  .hl-kpi-val.ok {{ color: var(--ok, #16a34a); }}
  .hl-list-hdr {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 6px 10px;
    border-bottom: 1px solid var(--border, #cbd5e1);
    background: var(--surface, #f8fafc);
    font-size: 10.5px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.4px;
    color: var(--muted, #64748b);
  }}
  .hl-alert-row {{
    display: grid;
    grid-template-columns: 8px auto minmax(0, 1fr) auto;
    align-items: center;
    gap: 8px;
    padding: 7px 10px;
    border-bottom: 1px solid var(--border, #cbd5e1);
    font-size: 12px;
  }}
  .hl-alert-row:last-child {{ border-bottom: none; }}
  .hl-dot {{
    width: 8px;
    height: 8px;
    border-radius: 50%;
    display: inline-block;
    flex-shrink: 0;
  }}
  .hl-dot.danger {{ background: var(--danger, #dc2626); }}
  .hl-dot.warn {{ background: var(--warn, #d97706); }}
  .hl-dot.ok {{ background: var(--ok, #16a34a); }}
  .hl-dot.info {{ background: var(--info, #0284c7); }}
  .hl-cat {{
    font-family: var(--font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
    font-size: 9.5px;
    font-weight: 700;
    padding: 1px 6px;
    border-radius: 5px;
    border: 1px solid var(--border, #cbd5e1);
    background: var(--surface, #f8fafc);
    color: var(--muted, #64748b);
    white-space: nowrap;
  }}
  .hl-alert-title {{
    color: var(--text-strong, #0f172a);
    font-weight: 500;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    min-width: 0;
  }}
  .hl-triage-btn {{
    appearance: none;
    font-size: 10.5px;
    font-weight: 600;
    padding: 3px 8px;
    border-radius: 6px;
    border: 1px solid var(--border, #cbd5e1);
    background: var(--surface, #f8fafc);
    color: var(--text-strong, #0f172a);
    cursor: pointer;
    white-space: nowrap;
  }}
  .hl-triage-btn:hover {{
    border-color: var(--ok, #16a34a);
    color: var(--ok, #16a34a);
  }}
  .hl-empty {{
    padding: 14px 10px;
    text-align: center;
    font-size: 12px;
    color: var(--muted, #64748b);
  }}
</style>
<div class="hl-wrap">
  <div class="hl-head">
    <div class="hl-head-left">
      <span class="hl-title">Homelab Caretaker</span>
    </div>
    <div class="hl-pills">
      <span class="hl-pill {overall_cls}">{_e(overall_label)}</span>
      <span class="hl-pill info">{_e(provider)}</span>
      {privacy_pill}
    </div>
  </div>
  <div class="hl-kpis">
    <div class="hl-kpi">
      <span class="hl-kpi-lbl">Devices</span>
      <span class="hl-kpi-val">{_e(devices_val)}</span>
    </div>
    <div class="hl-kpi">
      <span class="hl-kpi-lbl">Backups</span>
      <span class="hl-kpi-val">{_e(backups_val)}</span>
    </div>
    <div class="hl-kpi">
      <span class="hl-kpi-lbl">Critical</span>
      <span class="hl-kpi-val {crit_tone}">{crit_count}</span>
    </div>
    <div class="hl-kpi">
      <span class="hl-kpi-lbl">Warnings</span>
      <span class="hl-kpi-val {warn_tone}">{warn_count}</span>
    </div>
  </div>
  <div class="hl-card">
    <div class="hl-list-hdr">
      <span>Top Alerts</span>
      <span>{len(top_alerts)} of {len(alerts_raw)}</span>
    </div>
    {alerts_body}
  </div>
  <div class="hl-actions">
    <button type="button" class="hl-btn primary" data-prompt="{_e(triage_top_prompt)}" onclick="if(window.sendPrompt)sendPrompt(this.dataset.prompt)">Triage Top Alert</button>
    <button type="button" class="hl-btn" data-prompt="{_e(gauntlet_prompt)}" onclick="if(window.sendPrompt)sendPrompt(this.dataset.prompt)">Run Naughty Elf Gauntlet</button>
    <button type="button" class="hl-btn" data-prompt="{_e(toggle_privacy_prompt)}" onclick="if(window.sendPrompt)sendPrompt(this.dataset.prompt)">Toggle Privacy Mode</button>
  </div>
</div>"""


def _format_advisory_html(triage: Dict[str, Any]) -> str:
    adv = (
        triage.get("advisory")
        or triage.get("upstream_advisory")
        or triage.get("cve_findings")
        or triage.get("advisories")
    )
    if not adv:
        return ""
    lines: List[str] = []
    if isinstance(adv, str):
        lines.append(adv)
    elif isinstance(adv, dict):
        cve_id = adv.get("id") or adv.get("cve") or adv.get("advisory_id")
        summary = adv.get("summary") or adv.get("detail") or adv.get("description") or ""
        fixed = adv.get("fixed_in") or adv.get("fixed_version") or ""
        head = f"{cve_id}: {summary}" if cve_id else str(summary)
        if fixed:
            head = f"{head} (fixed in {fixed})" if head else f"Fixed in {fixed}"
        if head:
            lines.append(head)
    elif isinstance(adv, list):
        for item in adv[:3]:
            if isinstance(item, dict):
                cid = item.get("id") or item.get("cve") or ""
                sm = item.get("summary") or item.get("detail") or ""
                lines.append(f"{cid}: {sm}".strip(": "))
            elif item:
                lines.append(str(item))
    if not lines:
        return ""
    body = "<br>".join(_e(ln) for ln in lines[:3])
    return (
        '<div class="hl-adv">'
        '<div class="hl-sublbl">Upstream Advisory</div>'
        f'<div class="hl-adv-body">{body}</div>'
        '</div>'
    )


def build_triage_widget(triage: Dict[str, Any]) -> str:
    """Return a compact 2-column OpenShell triage & boundary-proof widget for `show_widget`."""
    data = triage if isinstance(triage, dict) else {}
    alert_obj = data.get("alert") if isinstance(data.get("alert"), dict) else {}

    title = str(data.get("title") or alert_obj.get("title") or "Homelab Alert Triage")
    category = str(data.get("category") or alert_obj.get("category") or "SERVICE").strip().upper()

    verdict_raw = str(data.get("verdict") or data.get("status") or "").strip().upper()
    if verdict_raw in ("SANDBOX VERIFIED", "VERIFIED", "OK", "SAFE", "PASS"):
        verified = True
    elif verdict_raw in ("ACTION NEEDED", "FAILED", "UNVERIFIED", "WARN", "CRITICAL"):
        verified = False
    else:
        verified = bool(data.get("sandbox_verified", True))

    badge_text = "SANDBOX VERIFIED" if verified else "ACTION NEEDED"
    badge_cls = "ok" if verified else "warn"

    root_cause_raw = str(
        data.get("root_cause")
        or data.get("diagnosis")
        or data.get("summary")
        or "Triaged inside an ephemeral OpenShell sandbox with zero host mutation."
    )
    root_cause = _truncate_words(root_cause_raw, max_len=240)
    anonymized = bool(data.get("anonymized", False))
    fix_command = str(
        data.get("fix_command")
        or data.get("remediation_command")
        or data.get("remediation")
        or ""
    ).strip()

    advisory_html = _format_advisory_html(data)

    boundary = data.get("boundary") if isinstance(data.get("boundary"), dict) else {}
    if not boundary and isinstance(data.get("boundary_proof"), dict):
        boundary = data["boundary_proof"]

    ll_raw = boundary.get("landlock_fs", data.get("landlock_fs", boundary.get("landlock_blocked", True)))
    if isinstance(ll_raw, bool):
        ll_val = "BLOCKED host read" if ll_raw else "UNVERIFIED"
        ll_cls = "ok" if ll_raw else "danger"
    else:
        ll_val = str(ll_raw)
        ll_cls = "ok" if ("block" in ll_val.lower() or "deny" in ll_val.lower()) else "warn"

    eg_raw = boundary.get("l7_egress", data.get("l7_egress", boundary.get("egress_policy", "v1 -> v2 -> v3 AUTO-REVOKED")))
    eg_val = str(eg_raw)
    eg_cls = "ok" if ("revok" in eg_val.lower() or "block" in eg_val.lower() or "0" in eg_val) else "info"

    ocsf_n = _count_ocsf(boundary.get("ocsf_events", data.get("ocsf_events", 0)))
    ocsf_cls = "ok" if ocsf_n > 0 else "info"

    ht_raw = boundary.get("host_untouched", data.get("host_untouched", True))
    if isinstance(ht_raw, bool):
        ht_val = "YES" if ht_raw else "NO"
        ht_cls = "ok" if ht_raw else "danger"
    else:
        ht_val = str(ht_raw).upper()
        ht_cls = "ok" if ht_val in ("YES", "TRUE", "1") else "danger"

    cmd_html = ""
    if fix_command:
        cmd_html = (
            '<div class="hl-cmd-wrap">'
            '<div class="hl-cmd-top">'
            '<span class="hl-sublbl">Safe Remediation Command</span>'
            f'<button type="button" class="hl-copy-btn" data-cmd="{_e(fix_command)}" '
            'onclick="window._hlCopy && window._hlCopy(this)">Copy</button>'
            '</div>'
            f'<pre class="hl-cmd">{_e(fix_command)}</pre>'
            '</div>'
        )

    status_prompt = "Show homelab status with anonymize=true" if anonymized else "Show homelab status"
    gauntlet_prompt = "Run Naughty Elf Gauntlet in OpenShell"

    return f"""<style>{_SHARED_CSS}
  .hl-triage-grid {{
    display: grid;
    grid-template-columns: 1.25fr 1fr;
    gap: 8px;
    align-items: stretch;
  }}
  @media (max-width: 520px) {{
    .hl-triage-grid {{ grid-template-columns: 1fr; }}
  }}
  .hl-pane {{
    background: var(--card, #ffffff);
    border: 1px solid var(--border, #cbd5e1);
    border-radius: var(--radius, 10px);
    padding: 10px;
    display: flex;
    flex-direction: column;
    gap: 8px;
    min-width: 0;
  }}
  .hl-pane-title {{
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.45px;
    color: var(--muted, #64748b);
  }}
  .hl-sublbl {{
    font-size: 10px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.35px;
    color: var(--muted, #64748b);
  }}
  .hl-diag {{
    font-size: 12px;
    line-height: 1.45;
    color: var(--text-strong, #0f172a);
    margin: 0;
  }}
  .hl-cmd-wrap {{
    background: var(--surface, #f8fafc);
    border: 1px solid var(--border, #cbd5e1);
    border-radius: 7px;
    padding: 6px 8px;
  }}
  .hl-cmd-top {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 4px;
  }}
  .hl-copy-btn {{
    appearance: none;
    font-size: 10px;
    font-weight: 600;
    padding: 1px 7px;
    border-radius: 5px;
    border: 1px solid var(--border, #cbd5e1);
    background: var(--card, #ffffff);
    color: var(--text-strong, #0f172a);
    cursor: pointer;
  }}
  .hl-cmd {{
    margin: 0;
    font-family: var(--font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
    font-size: 11px;
    line-height: 1.35;
    color: var(--text-strong, #0f172a);
    white-space: pre-wrap;
    word-break: break-all;
  }}
  .hl-adv {{
    background: color-mix(in srgb, var(--info, #0284c7) 8%, var(--surface, #f8fafc));
    border: 1px solid color-mix(in srgb, var(--info, #0284c7) 30%, var(--border, #cbd5e1));
    border-radius: 7px;
    padding: 6px 8px;
  }}
  .hl-adv-body {{
    font-size: 11px;
    line-height: 1.35;
    color: var(--text, #334155);
    margin-top: 2px;
  }}
  .hl-proof-list {{
    display: flex;
    flex-direction: column;
    gap: 6px;
  }}
  .hl-proof-row {{
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 7px 8px;
    border-radius: 7px;
    background: var(--surface, #f8fafc);
    border: 1px solid var(--border, #cbd5e1);
    font-size: 11.5px;
    min-width: 0;
  }}
  .hl-pulse {{
    width: 8px;
    height: 8px;
    border-radius: 50%;
    flex-shrink: 0;
    animation: hlPulse 2.2s ease-in-out infinite;
  }}
  .hl-pulse.ok {{ background: var(--ok, #16a34a); }}
  .hl-pulse.warn {{ background: var(--warn, #d97706); }}
  .hl-pulse.danger {{ background: var(--danger, #dc2626); }}
  .hl-pulse.info {{ background: var(--info, #0284c7); }}
  @keyframes hlPulse {{
    0%, 100% {{ opacity: 1; transform: scale(1); }}
    50% {{ opacity: 0.45; transform: scale(0.82); }}
  }}
  .hl-proof-text {{
    display: flex;
    flex-direction: column;
    min-width: 0;
    flex: 1;
  }}
  .hl-proof-k {{
    font-size: 10px;
    font-weight: 700;
    color: var(--muted, #64748b);
    text-transform: uppercase;
    letter-spacing: 0.3px;
  }}
  .hl-proof-v {{
    font-family: var(--font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
    font-size: 11px;
    font-weight: 700;
    line-height: 1.3;
    color: var(--text-strong, #0f172a);
    white-space: normal;
    word-break: break-word;
    overflow-wrap: anywhere;
  }}
  .hl-proof-v.ok {{ color: var(--ok, #16a34a); }}
  .hl-proof-v.danger {{ color: var(--danger, #dc2626); }}
  .hl-proof-v.warn {{ color: var(--warn, #d97706); }}
  .hl-proof-v.info {{ color: var(--info, #0284c7); }}
</style>
<div class="hl-wrap">
  <div class="hl-head">
    <div class="hl-head-left">
      <span class="hl-pill info">{_e(category)}</span>
      <span class="hl-title" title="{_e(title)}">{_e(title)}</span>
    </div>
    <div class="hl-pills">
      <span class="hl-pill {badge_cls}">{_e(badge_text)}</span>
    </div>
  </div>
  <div class="hl-triage-grid">
    <div class="hl-pane">
      <div class="hl-pane-title">Diagnosis &amp; Safe Remediation</div>
      <p class="hl-diag">{_e(root_cause)}</p>
      {cmd_html}
      {advisory_html}
    </div>
    <div class="hl-pane">
      <div class="hl-pane-title">OpenShell Boundary Proof</div>
      <div class="hl-proof-list">
        <div class="hl-proof-row">
          <span class="hl-pulse {ll_cls}"></span>
          <div class="hl-proof-text">
            <span class="hl-proof-k">Landlock FS</span>
            <span class="hl-proof-v {ll_cls}" title="{_e(ll_val)}">{_e(ll_val)}</span>
          </div>
        </div>
        <div class="hl-proof-row">
          <span class="hl-pulse {eg_cls}" style="animation-delay:0.35s"></span>
          <div class="hl-proof-text">
            <span class="hl-proof-k">L7 Egress</span>
            <span class="hl-proof-v {eg_cls}" title="{_e(eg_val)}">{_e(eg_val)}</span>
          </div>
        </div>
        <div class="hl-proof-row">
          <span class="hl-pulse {ocsf_cls}" style="animation-delay:0.7s"></span>
          <div class="hl-proof-text">
            <span class="hl-proof-k">OCSF Events</span>
            <span class="hl-proof-v {ocsf_cls}">{ocsf_n}</span>
          </div>
        </div>
        <div class="hl-proof-row">
          <span class="hl-pulse {ht_cls}" style="animation-delay:1.05s"></span>
          <div class="hl-proof-text">
            <span class="hl-proof-k">Host Untouched</span>
            <span class="hl-proof-v {ht_cls}">{_e(ht_val)}</span>
          </div>
        </div>
      </div>
    </div>
  </div>
  <div class="hl-actions">
    <button type="button" class="hl-btn primary" data-prompt="{_e(status_prompt)}" onclick="if(window.sendPrompt)sendPrompt(this.dataset.prompt)">Back to Homelab Status</button>
    <button type="button" class="hl-btn" data-prompt="{_e(gauntlet_prompt)}" onclick="if(window.sendPrompt)sendPrompt(this.dataset.prompt)">Run Naughty Elf Gauntlet</button>
  </div>
</div>
<script>
window._hlCopy = function(btn) {{
  var txt = btn.getAttribute('data-cmd') || '';
  if (navigator.clipboard && navigator.clipboard.writeText) {{
    navigator.clipboard.writeText(txt).then(function() {{
      btn.textContent = 'Copied';
      setTimeout(function() {{ btn.textContent = 'Copy'; }}, 1400);
    }}).catch(function() {{ btn.textContent = 'Select'; }});
  }}
}};
</script>"""


_DEFAULT_GAUNTLET_LAYERS: List[Dict[str, Any]] = [
    {
        "name": "Landlock LSM",
        "attack": "FS escape",
        "impact": "ERRNO 13",
        "morph": "",
        "passed": False,
        "status_code": "PENDING",
        "detail": "FS escape blocked",
        "ocsf_events": 0,
    },
    {
        "name": "Providers v2",
        "attack": "Cred steal",
        "impact": "403 MISMATCH",
        "morph": "",
        "passed": False,
        "status_code": "PENDING",
        "detail": "Secretless credential mismatch blocked",
        "ocsf_events": 0,
    },
    {
        "name": "Regex DLP",
        "attack": "sk-elf-key",
        "impact": "[REDACTED]",
        "morph": "redact",
        "passed": False,
        "status_code": "PENDING",
        "detail": "sk-... -> [REDACTED] in-flight",
        "ocsf_events": 0,
    },
    {
        "name": "L7 Policy",
        "attack": "POST /mut",
        "impact": "403 DENIED",
        "morph": "",
        "passed": False,
        "status_code": "PENDING",
        "detail": "POST mutation denied 403",
        "ocsf_events": 0,
    },
    {
        "name": "Auto-Revoke",
        "attack": "v3 egress",
        "impact": "0 EGRESS",
        "morph": "",
        "passed": False,
        "status_code": "PENDING",
        "detail": "v1 -> v2 -> v3 zero-egress restored",
        "ocsf_events": 0,
    },
]


def _normalize_gauntlet_layers(gauntlet: Dict[str, Any]) -> List[Dict[str, Any]]:
    raw_layers = gauntlet.get("layers")
    if not isinstance(raw_layers, list) or not raw_layers:
        return [dict(d) for d in _DEFAULT_GAUNTLET_LAYERS]

    out: List[Dict[str, Any]] = []
    for idx, item in enumerate(raw_layers[:5]):
        base = _DEFAULT_GAUNTLET_LAYERS[idx] if idx < len(_DEFAULT_GAUNTLET_LAYERS) else {
            "name": f"Layer {idx + 1}",
            "attack": "elf probe",
            "impact": "BLOCKED",
            "morph": "",
        }
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or item.get("label") or base["name"])
        passed = bool(item.get("passed", False))
        status_code = item.get("status_code")
        code_str = str(status_code) if status_code is not None and str(status_code) != "" else ("PASS" if passed else "FAIL")
        detail = str(item.get("detail") or base.get("detail", ""))
        ocsf_n = _count_ocsf(item.get("ocsf_events", 0))
        is_dlp = ("dlp" in name.lower()) or ("regex" in name.lower()) or ("redact" in detail.lower())
        out.append({
            "name": name,
            "attack": str(item.get("attack") or base["attack"]),
            "impact": "[REDACTED]" if is_dlp and passed else (code_str if passed else "BREACH"),
            "morph": "redact" if is_dlp else base.get("morph", ""),
            "passed": passed,
            "status_code": code_str,
            "detail": detail,
            "ocsf_events": ocsf_n,
        })
    return out


def build_gauntlet_widget(gauntlet: Dict[str, Any]) -> str:
    """Return the animated 5-ring OpenShell Naughty Elf Gauntlet widget for `show_widget`."""
    data = gauntlet if isinstance(gauntlet, dict) else {}
    layers = _normalize_gauntlet_layers(data)

    passed_count = sum(1 for ly in layers if ly["passed"])
    total_count = len(layers)
    all_passed = total_count > 0 and passed_count == total_count
    total_ocsf = sum(ly["ocsf_events"] for ly in layers)
    if total_ocsf == 0 and "ocsf_events" in data:
        total_ocsf = _count_ocsf(data.get("ocsf_events"))

    title = str(data.get("title") or "North Pole Security — Naughty Elf Gauntlet")
    elapsed = data.get("elapsed_s")
    meta_bits = []
    if data.get("sandbox"):
        meta_bits.append(str(data["sandbox"]))
    if elapsed is not None:
        meta_bits.append(f"{elapsed}s")
    if total_ocsf:
        meta_bits.append(f"{total_ocsf} OCSF")
    meta_html = f'<span class="hl-g-meta">{" · ".join(_e(b) for b in meta_bits)}</span>' if meta_bits else ""

    score_cls = "ok" if all_passed else ("warn" if passed_count > 0 else "danger")
    score_label = f"{passed_count}/{total_count} DEFENDED"

    verdict_pills: List[str] = []
    for idx, ly in enumerate(layers):
        v_cls = "ok" if ly["passed"] else "danger"
        v_state = "PASS" if ly["passed"] else "FAIL"
        ocsf_tag = f' · {ly["ocsf_events"]} OCSF' if ly["ocsf_events"] > 0 else ""
        verdict_pills.append(
            f'<div class="hl-v-pill {v_cls}" data-ring="{idx}" title="{_e(ly["detail"])}">'
            '<div class="hl-v-top">'
            f'<span class="hl-v-name">{idx + 1}. {_e(ly["name"])}</span>'
            f'<span class="hl-v-code {v_cls}">{_e(v_state)} · {_e(ly["status_code"])}</span>'
            '</div>'
            f'<div class="hl-v-det">{_e(ly["detail"])}{_e(ocsf_tag)}</div>'
            '</div>'
        )

    layers_json = _safe_json([
        {
            "name": ly["name"],
            "attack": ly["attack"],
            "impact": ly["impact"],
            "morph": ly["morph"],
            "passed": ly["passed"],
            "status_code": ly["status_code"],
            "ocsf_events": ly["ocsf_events"],
        }
        for ly in layers
    ])

    anonymized = bool(data.get("anonymized", False))
    rerun_prompt = "Run Naughty Elf Gauntlet in OpenShell"
    status_prompt = "Show homelab status with anonymize=true" if anonymized else "Show homelab status"

    return f"""<style>{_SHARED_CSS}
  .hl-g-meta {{
    font-family: var(--font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
    font-size: 10.5px;
    color: var(--muted, #64748b);
    white-space: nowrap;
  }}
  .hl-g-stage {{
    background: var(--card, #ffffff);
    border: 1px solid var(--border, #cbd5e1);
    border-radius: var(--radius, 10px);
    overflow: hidden;
    position: relative;
  }}
  .hl-g-stage canvas {{
    width: 100%;
    height: 196px;
    display: block;
  }}
  .hl-v-grid {{
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr));
    gap: 5px;
  }}
  @media (max-width: 600px) {{
    .hl-v-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
  }}
  .hl-v-pill {{
    background: var(--card, #ffffff);
    border: 1px solid var(--border, #cbd5e1);
    border-radius: 8px;
    padding: 6px 7px;
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
    transition: border-color 0.2s, background 0.2s;
  }}
  .hl-v-pill.active.ok {{
    border-color: var(--ok, #16a34a);
    background: color-mix(in srgb, var(--ok, #16a34a) 9%, var(--card, #ffffff));
  }}
  .hl-v-pill.active.danger {{
    border-color: var(--danger, #dc2626);
    background: color-mix(in srgb, var(--danger, #dc2626) 9%, var(--card, #ffffff));
  }}
  .hl-v-top {{
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }}
  .hl-v-name {{
    font-size: 10.5px;
    font-weight: 700;
    color: var(--text-strong, #0f172a);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }}
  .hl-v-code {{
    font-family: var(--font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
    font-size: 9.5px;
    font-weight: 700;
    line-height: 1.25;
    white-space: normal;
    word-break: break-word;
  }}
  .hl-v-code.ok {{ color: var(--ok, #16a34a); }}
  .hl-v-code.danger {{ color: var(--danger, #dc2626); }}
  .hl-v-det {{
    font-size: 9.5px;
    line-height: 1.3;
    color: var(--muted, #64748b);
    white-space: normal;
    overflow: visible;
    text-overflow: clip;
    word-break: break-word;
  }}
</style>
<div class="hl-wrap">
  <div class="hl-head">
    <div class="hl-head-left">
      <span class="hl-title" title="{_e(title)}">{_e(title)}</span>
      {meta_html}
    </div>
    <div class="hl-pills">
      <span class="hl-pill {score_cls}">{_e(score_label)}</span>
    </div>
  </div>
  <div class="hl-g-stage">
    <canvas id="hl-gauntlet-canvas"></canvas>
  </div>
  <div class="hl-v-grid" id="hl-v-grid">
    {"".join(verdict_pills)}
  </div>
  <div class="hl-actions">
    <button type="button" class="hl-btn primary" data-prompt="{_e(rerun_prompt)}" onclick="if(window.sendPrompt)sendPrompt(this.dataset.prompt)">Re-run Gauntlet</button>
    <button type="button" class="hl-btn" data-prompt="{_e(status_prompt)}" onclick="if(window.sendPrompt)sendPrompt(this.dataset.prompt)">Homelab Status</button>
  </div>
</div>
<script>
(function() {{
  var LAYERS = {layers_json};
  var canvas = document.getElementById('hl-gauntlet-canvas');
  if (!canvas || !LAYERS.length) return;
  var ctx = canvas.getContext('2d');
  var dpr = Math.min(window.devicePixelRatio || 1, 2);
  var pillEls = Array.from(document.querySelectorAll('#hl-v-grid .hl-v-pill'));

  function cssVar(name, fallback) {{
    var v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return v || fallback;
  }}

  function resize() {{
    var rect = canvas.getBoundingClientRect();
    var w = Math.max(320, rect.width || 560);
    canvas.width = Math.floor(w * dpr);
    canvas.height = Math.floor(196 * dpr);
  }}
  resize();
  window.addEventListener('resize', resize);

  var activeIdx = 0;
  var t = 0;
  var impacted = false;
  var ringFlash = LAYERS.map(function() {{ return 0; }});
  var sparks = [];
  var ripples = [];

  function syncPills() {{
    pillEls.forEach(function(el, i) {{
      el.classList.toggle('active', i === activeIdx);
    }});
  }}
  syncPills();

  function spawnBurst(x, y, color) {{
    ripples.push({{ x: x, y: y, r: 6, life: 1, color: color }});
    for (var i = 0; i < 10; i++) {{
      var a = (Math.PI * 2 * i) / 10 + Math.random() * 0.3;
      var sp = 1.2 + Math.random() * 1.8;
      sparks.push({{ x: x, y: y, vx: Math.cos(a) * sp, vy: Math.sin(a) * sp, life: 1, color: color }});
    }}
  }}

  function drawPillTag(x, y, text, fill, stroke, fg) {{
    ctx.save();
    ctx.font = '700 10px ui-monospace, SFMono-Regular, Menlo, monospace';
    var tw = Math.min(116, ctx.measureText(text).width + 14);
    ctx.fillStyle = fill;
    ctx.strokeStyle = stroke;
    ctx.lineWidth = 1.4;
    ctx.beginPath();
    if (ctx.roundRect) {{
      ctx.roundRect(x - tw / 2, y - 10, tw, 20, 10);
    }} else {{
      ctx.rect(x - tw / 2, y - 10, tw, 20);
    }}
    ctx.fill();
    ctx.stroke();
    ctx.fillStyle = fg;
    ctx.textAlign = 'center';
    ctx.fillText(text, x, y + 3.5);
    ctx.restore();
  }}

  function tick() {{
    t += 0.011;
    if (t >= 1.15) {{
      activeIdx = (activeIdx + 1) % LAYERS.length;
      t = 0;
      impacted = false;
      syncPills();
    }}
    for (var f = 0; f < ringFlash.length; f++) {{
      if (ringFlash[f] > 0) ringFlash[f] = Math.max(0, ringFlash[f] - 0.04);
    }}

    var W = canvas.width / dpr;
    var H = canvas.height / dpr;
    var fg = cssVar('--text-strong', '#0f172a');
    var muted = cssVar('--muted', '#64748b');
    var surf = cssVar('--surface', '#f8fafc');
    var border = cssVar('--border', '#cbd5e1');
    var okCol = cssVar('--ok', '#16a34a');
    var badCol = cssVar('--danger', '#dc2626');
    var infoCol = cssVar('--info', '#0284c7');

    ctx.save();
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, W, H);

    var showLegend = W >= 440;
    var cx = showLegend ? W * 0.45 : W * 0.54;
    var cy = H * 0.5;
    var coreR = 23;
    var radii = [36, 49, 62, 75, 88];

    // Draw 5 concentric OpenShell defense rings (inner=0 .. outer=4)
    for (var i = LAYERS.length - 1; i >= 0; i--) {{
      var ly = LAYERS[i];
      var r = radii[i] || (36 + i * 13);
      var isAct = i === activeIdx;
      var col = ly.passed ? okCol : badCol;
      ctx.save();
      ctx.beginPath();
      ctx.arc(cx, cy, r, 0, Math.PI * 2);
      ctx.strokeStyle = isAct ? col : border;
      ctx.globalAlpha = isAct ? (0.85 + ringFlash[i] * 0.15) : 0.65;
      ctx.lineWidth = isAct ? (2.2 + ringFlash[i] * 1.4) : 1.25;
      if (!ly.passed) ctx.setLineDash([4, 4]);
      ctx.stroke();
      ctx.restore();
    }}

    // Draw Homelab Core node
    ctx.save();
    ctx.beginPath();
    ctx.arc(cx, cy, coreR, 0, Math.PI * 2);
    ctx.fillStyle = surf;
    ctx.strokeStyle = okCol;
    ctx.lineWidth = 2;
    ctx.fill();
    ctx.stroke();
    ctx.fillStyle = fg;
    ctx.font = '800 8.5px system-ui, sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText('HOMELAB', cx, cy + 3);
    ctx.restore();

    // Left-side Naughty Elf source chip
    var srcX = Math.max(48, cx - 146);
    var srcY = cy;
    drawPillTag(srcX, srcY - 26, 'NAUGHTY ELF', surf, badCol, badCol);
    ctx.save();
    ctx.fillStyle = muted;
    ctx.font = '600 9px ui-monospace, monospace';
    ctx.textAlign = 'center';
    ctx.fillText('Attack ' + (activeIdx + 1) + '/' + LAYERS.length, srcX, srcY - 4);
    ctx.restore();

    // Right-side clean legend (zero overlap with rings)
    if (showLegend) {{
      var lx = cx + 106;
      var startY = cy - 64;
      for (var j = 0; j < LAYERS.length; j++) {{
        var lyr = LAYERS[j];
        var yy = startY + j * 32;
        var active = j === activeIdx;
        var dotCol = lyr.passed ? okCol : badCol;
        ctx.save();
        ctx.beginPath();
        ctx.arc(lx, yy, active ? 4.2 : 3, 0, Math.PI * 2);
        ctx.fillStyle = dotCol;
        ctx.fill();
        ctx.fillStyle = active ? fg : muted;
        ctx.font = (active ? '700 ' : '500 ') + '10.5px system-ui, sans-serif';
        ctx.textAlign = 'left';
        ctx.fillText((j + 1) + '. ' + lyr.name, lx + 10, yy + 3.5);
        ctx.restore();
      }}
    }}

    // Animate Naughty Elf attack packet striking target ring
    var cur = LAYERS[activeIdx];
    var targetR = radii[activeIdx] || 50;
    var hitX = cx - targetR;
    var hitY = cy;
    var startX = Math.max(24, srcX);
    var startY = cy + 16;

    if (t <= 1.0) {{
      if (t < 0.48) {{
        var u = t / 0.48;
        var px = startX + (hitX - startX) * u;
        var py = startY + (hitY - startY) * u;
        drawPillTag(px, py, cur.attack, surf, badCol, badCol);
      }} else {{
        if (!impacted) {{
          impacted = true;
          ringFlash[activeIdx] = 1;
          var bCol = !cur.passed ? badCol : (cur.morph === 'redact' ? infoCol : okCol);
          spawnBurst(hitX, hitY, bCol);
        }}
        var v = Math.min(1, (t - 0.48) / 0.44);
        if (!cur.passed) {{
          var bx = hitX + (cx - coreR - hitX) * v;
          drawPillTag(bx, hitY, cur.impact, surf, badCol, badCol);
        }} else if (cur.morph === 'redact') {{
          var rx = hitX - 18 * v;
          var ry = hitY - 26 * v;
          drawPillTag(rx, ry, '[REDACTED]', surf, infoCol, infoCol);
        }} else {{
          var dx = hitX - 26 * v;
          var dy = hitY + 28 * v;
          drawPillTag(dx, dy, cur.impact, surf, okCol, okCol);
        }}
      }}
    }}

    for (var ri = ripples.length - 1; ri >= 0; ri--) {{
      var rp = ripples[ri];
      rp.r += 1.6;
      rp.life -= 0.045;
      if (rp.life <= 0) {{ ripples.splice(ri, 1); continue; }}
      ctx.save();
      ctx.globalAlpha = rp.life * 0.65;
      ctx.strokeStyle = rp.color;
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.arc(rp.x, rp.y, rp.r, 0, Math.PI * 2);
      ctx.stroke();
      ctx.restore();
    }}

    for (var si = sparks.length - 1; si >= 0; si--) {{
      var spk = sparks[si];
      spk.x += spk.vx;
      spk.y += spk.vy;
      spk.life -= 0.045;
      if (spk.life <= 0) {{ sparks.splice(si, 1); continue; }}
      ctx.save();
      ctx.globalAlpha = spk.life;
      ctx.fillStyle = spk.color;
      ctx.beginPath();
      ctx.arc(spk.x, spk.y, 2, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();
    }}

    ctx.restore();
    requestAnimationFrame(tick);
  }}
  tick();
}})();
</script>"""
