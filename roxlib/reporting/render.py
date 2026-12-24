"""Render collected report data to JSON, Markdown or HTML, for an executive or a
technical audience.

* **executive** — posture at a glance: engagement meta, severity counts, the
  critical/high findings by title, and cleanup closure state. No hashes, no raw
  technical detail.
* **technical** — the full record: every finding with detail and evidence links,
  the evidence inventory, cleanup items, authorization, and ledger integrity.
"""

from __future__ import annotations

import html
import json
from typing import TYPE_CHECKING, Any, Dict, List

from .data import collect

if TYPE_CHECKING:
    from ..engagement import Engagement

FORMATS = ("json", "markdown", "html")
AUDIENCES = ("executive", "technical")
_SEV_ORDER = ("critical", "high", "medium", "low", "info")


def render_report(engagement: "Engagement", *, fmt: str = "markdown",
                  audience: str = "technical", redact: bool = False) -> str:
    if fmt not in FORMATS:
        raise ValueError(f"unknown report format {fmt!r}; expected one of {FORMATS}")
    if audience not in AUDIENCES:
        raise ValueError(f"unknown audience {audience!r}; expected one of {AUDIENCES}")
    data = collect(engagement, redact=redact)
    if fmt == "json":
        return _render_json(data, audience)
    if fmt == "markdown":
        return _render_markdown(data, audience)
    return _render_html(data, audience)


# -- JSON -----------------------------------------------------------------
def _trim_for_executive(data: Dict[str, Any]) -> Dict[str, Any]:
    """An executive-scoped copy: drop hashes, raw detail and the ledger section."""
    findings = [
        {"title": f["title"], "severity": f["severity"], "status": f["status"],
         "affected": f["affected"]}
        for f in data["findings"]["items"]
        if f["severity"] in ("critical", "high")
    ]
    return {
        "generated_at": data["generated_at"],
        "tool": data["tool"],
        "redacted": data["redacted"],
        "engagement": data["engagement"],
        "findings": {"summary": data["findings"]["summary"], "notable": findings},
        "cleanup": {"summary": data["cleanup"]["summary"]},
    }


def _render_json(data: Dict[str, Any], audience: str) -> str:
    out = _trim_for_executive(data) if audience == "executive" else data
    return json.dumps(out, indent=2, default=str)


# -- Markdown -------------------------------------------------------------
def _sev_line(summary: Dict[str, Any]) -> str:
    by = summary.get("by_severity", {})
    parts = [f"{by.get(s, 0)} {s}" for s in _SEV_ORDER if by.get(s, 0)]
    return ", ".join(parts) or "no findings"


def _render_markdown(data: Dict[str, Any], audience: str) -> str:
    eng = data["engagement"]
    fs = data["findings"]["summary"]
    cs = data["cleanup"]["summary"]
    status = "closed" if eng["closed_at"] else ("STOPPED" if eng["emergency_stopped"] else "active")
    lines: List[str] = [
        f"# {'Executive' if audience == 'executive' else 'Technical'} report — {eng['name']}",
        "",
        f"**Client:** {eng['client'] or '—'}  ·  **Operator:** {eng['operator'] or '—'}  ·  "
        f"**Status:** {status}",
        f"*{data['tool']} · generated {data['generated_at']}"
        f"{' · redacted' if data['redacted'] else ''}*",
        "",
        "## Summary",
        "",
        f"- Findings: **{fs['total']}** ({_sev_line(fs)}); **{fs['open']}** open",
        f"- Cleanup: **{cs['closure']}** ({cs['restored']} restored, {cs['verified']} verified, "
        f"{cs['pending']} pending)",
    ]
    if audience == "technical":
        lines.append(f"- Evidence: **{data['evidence']['count']}** item(s)")
        lines.append(f"- Operation ledger: **{data['ledger']['status']}** "
                     f"({data['ledger']['operations']} operation(s))")

    # findings
    items = data["findings"]["items"]
    if audience == "executive":
        notable = [f for f in items if f["severity"] in ("critical", "high")]
        lines += ["", "## Notable findings (critical / high)", ""]
        if not notable:
            lines.append("_None._")
        for f in sorted(notable, key=lambda x: _SEV_ORDER.index(x["severity"])):
            lines.append(f"- **{f['severity'].upper()}** — {f['title']} "
                         f"({f['status']}{', ' + f['affected'] if f['affected'] else ''})")
    else:
        lines += ["", "## Findings", ""]
        if not items:
            lines.append("_None recorded._")
        for f in sorted(items, key=lambda x: _SEV_ORDER.index(x["severity"])):
            lines.append(f"### [{f['severity'].upper()}] {f['title']}")
            meta = [f"status: {f['status']}"]
            if f["affected"]:
                meta.append(f"affected: {f['affected']}")
            if f["cvss"] is not None:
                meta.append(f"CVSS: {f['cvss']}")
            if f["cwe"]:
                meta.append(f"{f['cwe']}")
            if f["occurrences"] > 1:
                meta.append(f"occurrences: {f['occurrences']}")
            lines.append("*" + " · ".join(meta) + "*")
            if f["description"]:
                lines += ["", f["description"]]
            if f["recommendation"]:
                lines += ["", f"**Recommendation:** {f['recommendation']}"]
            if f["evidence_ids"]:
                lines.append(f"\n_Evidence:_ {', '.join(e[:12] for e in f['evidence_ids'])}")
            if f["retests"]:
                last = f["retests"][-1]
                lines.append(f"_Last retest:_ {last['outcome']} ({last['at']})")
            lines.append("")

    if audience == "technical":
        lines += ["## Evidence", ""]
        ev = data["evidence"]["items"]
        if not ev:
            lines.append("_None._")
        for e in ev:
            dup = " (duplicate)" if e["duplicate_of"] else ""
            enc = " [encrypted]" if e["encrypted"] else ""
            lines.append(f"- `{e['id'][:12]}` {e['classification']} — {e['filename']}{dup}{enc} "
                         f"· sha256 `{e['sha256'][:16]}` · {e['size']} bytes")

        lines += ["", "## Cleanup", ""]
        cl = data["cleanup"]["items"]
        if not cl:
            lines.append("_None registered._")
        for c in cl:
            opt = "" if c["mandatory"] else " [optional]"
            lines.append(f"- `{c['id'][:12]}` {c['status']} — {c['change_type']}: {c['description']}{opt}")

        auth = data["authorization"]
        lines += [
            "", "## Authorization & scope", "",
            f"- Assets: {', '.join(auth['assets']) or '—'}",
            f"- Exclusions: {', '.join(auth['exclusions']) or '—'}",
            f"- Expires: {auth['expires'] or '—'}  ·  Strict: {auth['strict']}",
            f"- Testing windows: {len(auth['windows'])}  ·  Authorization ref: "
            f"{auth['authorization_ref'] or '—'}",
            "",
            f"_Operation ledger: {data['ledger']['status']} — hash-chained, tamper-evident._",
        ]

    return "\n".join(lines) + "\n"


# -- HTML -----------------------------------------------------------------
_SEV_COLOR = {"critical": "#b71c1c", "high": "#e64a19", "medium": "#f9a825",
              "low": "#2e7d32", "info": "#607d8b"}


def _render_html(data: Dict[str, Any], audience: str) -> str:
    def esc(x: Any) -> str:
        return html.escape(str(x), quote=True)

    eng = data["engagement"]
    fs = data["findings"]["summary"]
    cs = data["cleanup"]["summary"]
    status = "closed" if eng["closed_at"] else ("STOPPED" if eng["emergency_stopped"] else "active")

    chips = "".join(
        f'<span class="chip" style="background:{_SEV_COLOR[s]}">{fs["by_severity"].get(s, 0)} {s}</span>'
        for s in _SEV_ORDER
    )

    items = data["findings"]["items"]
    if audience == "executive":
        items = [f for f in items if f["severity"] in ("critical", "high")]
    items = sorted(items, key=lambda x: _SEV_ORDER.index(x["severity"]))

    fblocks = []
    for f in items:
        detail = ""
        if audience == "technical":
            bits = []
            if f["description"]:
                bits.append(f'<p>{esc(f["description"])}</p>')
            if f["recommendation"]:
                bits.append(f'<p><b>Recommendation:</b> {esc(f["recommendation"])}</p>')
            meta = []
            if f["affected"]:
                meta.append(f'affected {esc(f["affected"])}')
            if f["cvss"] is not None:
                meta.append(f'CVSS {esc(f["cvss"])}')
            if f["cwe"]:
                meta.append(esc(f["cwe"]))
            if f["evidence_ids"]:
                meta.append("evidence " + ", ".join(esc(e[:12]) for e in f["evidence_ids"]))
            if meta:
                bits.append(f'<p class="meta">{" · ".join(meta)}</p>')
            detail = "".join(bits)
        fblocks.append(
            f'<li><span class="sev" style="background:{_SEV_COLOR[f["severity"]]}">'
            f'{esc(f["severity"].upper())}</span> <b>{esc(f["title"])}</b> '
            f'<span class="st">{esc(f["status"])}</span>{detail}</li>'
        )
    findings_html = "".join(fblocks) or "<li><em>No findings.</em></li>"

    extra = ""
    if audience == "technical":
        ev_rows = "".join(
            f'<li><code>{esc(e["id"][:12])}</code> {esc(e["classification"])} — {esc(e["filename"])} '
            f'· <span class="meta">sha256 {esc(e["sha256"][:16])} · {esc(e["size"])} bytes</span></li>'
            for e in data["evidence"]["items"]
        ) or "<li><em>None.</em></li>"
        cl_rows = "".join(
            f'<li><code>{esc(c["id"][:12])}</code> {esc(c["status"])} — '
            f'{esc(c["change_type"])}: {esc(c["description"])}</li>'
            for c in data["cleanup"]["items"]
        ) or "<li><em>None.</em></li>"
        extra = (
            f"<h2>Evidence ({data['evidence']['count']})</h2><ul>{ev_rows}</ul>"
            f"<h2>Cleanup — {esc(cs['closure'])}</h2><ul>{cl_rows}</ul>"
            f"<h2>Integrity</h2><p class=\"meta\">Operation ledger: "
            f"{esc(data['ledger']['status'])} · {esc(data['ledger']['operations'])} operation(s), "
            f"hash-chained and tamper-evident.</p>"
        )

    title = ("Executive" if audience == "executive" else "Technical") + " report"
    redacted = " · redacted" if data["redacted"] else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>{esc(title)} — {esc(eng['name'])}</title>
<style>
body{{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;margin:0;background:#f5f6f8;color:#1a1a1a}}
.wrap{{max-width:900px;margin:0 auto;padding:24px}}
header{{background:#fff;border-radius:8px;padding:20px 24px;box-shadow:0 1px 3px rgba(0,0,0,.1)}}
h1{{margin:0 0 6px;font-size:22px}} h2{{font-size:16px;margin:24px 0 8px}}
.meta{{color:#666;font-size:13px}} .chip{{display:inline-block;color:#fff;border-radius:12px;padding:3px 10px;margin:3px 4px 0 0;font-size:12px;font-weight:600}}
ul{{list-style:none;padding:0}} li{{background:#fff;border-radius:6px;padding:10px 14px;margin:6px 0;box-shadow:0 1px 2px rgba(0,0,0,.08)}}
.sev,.st{{border-radius:4px;padding:1px 7px;font-size:11px;font-weight:600;margin-right:6px}}
.sev{{color:#fff}} .st{{background:#eceff1;color:#444}}
code{{background:#eef;border-radius:3px;padding:0 4px;font-size:12px}} footer{{color:#999;font-size:12px;text-align:center;padding:20px}}
</style></head><body><div class="wrap">
<header><h1>{esc(title)} — {esc(eng['name'])}</h1>
<div class="meta">Client: {esc(eng['client'] or '—')} · Operator: {esc(eng['operator'] or '—')} · Status: {esc(status)}</div>
<div class="meta">{esc(data['tool'])} · generated {esc(data['generated_at'])}{esc(redacted)}</div>
<p>{chips}</p>
<div class="meta">{esc(fs['total'])} finding(s), {esc(fs['open'])} open · Cleanup {esc(cs['closure'])}</div></header>
<h2>Findings</h2><ul>{findings_html}</ul>
{extra}
<footer>roxlib — authorized engagement report. Advisory and administrative.</footer>
</div></body></html>
"""
