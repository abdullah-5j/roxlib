"""Render a Forecast to Markdown / HTML, and a set of forecasts to an ATT&CK
Navigator layer (JSON) for visualising predicted detectability across the matrix.
"""

from __future__ import annotations

import html
from typing import Any, Dict, List

_LEVEL_COLORS = {"critical": "#7b1fa2", "high": "#c62828", "medium": "#ef6c00", "low": "#f9a825", "info": "#1565c0"}


def _as_dict(fc: Any) -> Dict[str, Any]:
    return fc.to_dict() if hasattr(fc, "to_dict") else dict(fc)


def forecast_to_markdown(fc: Any) -> str:
    d = _as_dict(fc)
    lines = [f"# Roxlib Foresight - `{d.get('action', '')}`", ""]
    if d.get("unknown"):
        detect = "UNKNOWN — no known technique matched; forecast unavailable"
    else:
        detect = f"{d.get('level', 'info').upper()} ({d.get('score', 0)}/100)"
    lines.append(f"**Detectability:** {detect} | "
                 f"ruleset: {d.get('ruleset', '')} | platform: {d.get('platform', '')}")
    techs = d.get("techniques") or []
    if techs:
        lines.append("\n## Techniques\n")
        for t in techs:
            lines.append(f"- `{t.get('id')}` {t.get('name')} ({t.get('tactic')})")
    tel = d.get("telemetry") or []
    if tel:
        lines.append("\n## Telemetry emitted\n")
        for e in tel:
            lines.append(f"- {e.get('sensor')} {e.get('event_id')} - {e.get('description')}")
    rules = d.get("matched_rules") or []
    lines.append("\n## Rules likely to fire\n")
    if rules:
        for r in rules:
            lines.append(f"- **[{r.get('level', '').upper()}]** {r.get('title')} (`{r.get('id')}`, {r.get('source')}) - {r.get('why')}")
    else:
        lines.append("- (none in this ruleset)")
    bd = d.get("score_breakdown") or []
    if bd:
        lines.append("\n## Score breakdown\n")
        for c in bd:
            lines.append(f"- +{c.get('points')} - {c.get('reason')}")
    alts = d.get("alternatives") or []
    if alts:
        lines.append("\n## Quieter alternatives\n")
        for a in alts:
            lines.append(f"- {a.get('option')} (~{a.get('expected_delta')} score) - {a.get('rationale')}")
    for n in d.get("notes") or []:
        lines.append(f"\n> {n}")
    return "\n".join(lines) + "\n"


def forecast_to_html(fc: Any) -> str:
    d = _as_dict(fc)

    def esc(x: Any) -> str:
        return html.escape(str(x), quote=True)

    level = str(d.get("level", "info")).lower()
    color = _LEVEL_COLORS.get(level, "#607d8b")
    if d.get("unknown"):
        color = "#607d8b"
        badge_text = "Detectability: UNKNOWN &mdash; forecast unavailable"
    else:
        badge_text = f"Detectability: {esc(level).upper()} &middot; {esc(d.get('score', 0))}/100"
    rules = "".join(
        f'<li><span class="lvl" style="background:{_LEVEL_COLORS.get(str(r.get("level")).lower(), "#777")}">'
        f'{esc(str(r.get("level")).upper())}</span> {esc(r.get("title"))} '
        f'<code>{esc(r.get("id"))}</code> <span class="src">{esc(r.get("source"))}</span>'
        f'<div class="why">{esc(r.get("why"))}</div></li>'
        for r in (d.get("matched_rules") or [])
    ) or "<li><em>No rules in this ruleset.</em></li>"
    tel = "".join(f"<li>{esc(e.get('sensor'))} {esc(e.get('event_id'))} - {esc(e.get('description'))}</li>"
                  for e in (d.get("telemetry") or []))
    alts = "".join(f"<li>{esc(a.get('option'))} <span class=\"delta\">~{esc(a.get('expected_delta'))}</span>"
                   f"<div class=\"why\">{esc(a.get('rationale'))}</div></li>" for a in (d.get("alternatives") or []))
    techs = ", ".join(f"{esc(t.get('id'))} {esc(t.get('name'))}" for t in (d.get("techniques") or [])) or "—"

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Roxlib Foresight - {esc(d.get('action',''))}</title>
<style>
body{{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;margin:0;background:#f5f6f8;color:#1a1a1a}}
.wrap{{max-width:860px;margin:0 auto;padding:24px}}
header{{background:#fff;border-radius:8px;padding:20px 24px;box-shadow:0 1px 3px rgba(0,0,0,.1)}}
h1{{margin:0 0 6px;font-size:20px}} h2{{font-size:15px;margin:22px 0 8px}}
.badge{{display:inline-block;color:#fff;padding:4px 12px;border-radius:12px;font-weight:600;font-size:13px;background:{color}}}
.meta{{color:#666;font-size:13px}} ul{{list-style:none;padding:0}} li{{background:#fff;border-radius:6px;padding:10px 14px;margin:6px 0;box-shadow:0 1px 2px rgba(0,0,0,.08)}}
.lvl{{color:#fff;border-radius:4px;padding:1px 7px;font-size:11px;font-weight:600;margin-right:6px}}
.src{{color:#888;font-size:11px}} .why{{color:#555;font-size:12px;margin-top:4px}} .delta{{color:#2e7d32;font-weight:600}}
code{{background:#eef;border-radius:3px;padding:0 4px;font-size:12px}} footer{{color:#999;font-size:12px;text-align:center;padding:20px}}
</style></head><body><div class="wrap">
<header><h1>Roxlib Foresight - {esc(d.get('action',''))}</h1>
<div class="meta">Techniques: {techs} · ruleset {esc(d.get('ruleset',''))} · {esc(d.get('platform',''))}</div>
<p><span class="badge">{badge_text}</span></p></header>
<h2>Telemetry emitted</h2><ul>{tel or '<li><em>none</em></li>'}</ul>
<h2>Rules likely to fire</h2><ul>{rules}</ul>
<h2>Quieter alternatives</h2><ul>{alts or '<li><em>none recorded</em></li>'}</ul>
<footer>Roxlib Foresight - advisory, authorized use only. A relative loudness estimate, not a probability.</footer>
</div></body></html>
"""


def navigator_layer(forecasts: List[Any], *, name: str = "Roxlib Foresight") -> Dict[str, Any]:
    """Build an ATT&CK Navigator layer scoring techniques by predicted detectability."""
    techniques: List[Dict[str, Any]] = []
    seen: set = set()
    for fc in forecasts:
        d = _as_dict(fc)
        score = int(d.get("score", 0))
        for t in d.get("techniques") or []:
            tid = t.get("id")
            if not tid or tid in seen:
                continue
            seen.add(tid)
            techniques.append({
                "techniqueID": tid,
                "score": score,
                "comment": f"{d.get('level', 'info')} ({score}/100) - {d.get('action', '')}",
                "enabled": True,
            })
    return {
        "name": name,
        "versions": {"attack": "15", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Predicted detectability by Roxlib Foresight (higher = louder).",
        "techniques": techniques,
        "gradient": {"colors": ["#1565c0", "#f9a825", "#c62828"], "minValue": 0, "maxValue": 100},
    }


__all__ = ["forecast_to_markdown", "forecast_to_html", "navigator_layer"]
