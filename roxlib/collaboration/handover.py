"""Build a handover summary so an engagement can pass cleanly between operators.

The handover answers the questions a relieving operator actually has: who holds
the lead, is the engagement stopped, what open findings and outstanding cleanup
exist, who owns each, and what is still unassigned.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Dict, List

from ..evidence.redaction import redact_text

if TYPE_CHECKING:
    from ..engagement import Engagement

_UNASSIGNED = "(unassigned)"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def build_handover(engagement: "Engagement", *, redact: bool = False) -> Dict[str, Any]:
    """Collect the handover view of the engagement."""
    from .. import __version__

    def r(text: str) -> str:
        return redact_text(text) if (text and redact) else text

    auth = engagement.authorization
    status = "closed" if engagement.closed_at else ("STOPPED" if auth.emergency_stopped else "active")

    f_by: "defaultdict[str, List[Dict[str, Any]]]" = defaultdict(list)
    open_findings = [f for f in engagement.findings.list() if f.is_open()]
    for f in open_findings:
        f_by[f.assignee or _UNASSIGNED].append({
            "id": f.id, "severity": f.severity, "status": f.status,
            "title": r(f.title), "affected": f.affected,
        })

    c_by: "defaultdict[str, List[Dict[str, Any]]]" = defaultdict(list)
    outstanding = engagement.cleanup.outstanding()
    for c in outstanding:
        owner = c.assignee or c.owner or _UNASSIGNED
        c_by[owner].append({
            "id": c.id, "change_type": c.change_type, "status": c.status,
            "description": r(c.description), "target": c.target,
        })

    v = engagement.verify_detailed()
    return {
        "generated_at": _now_iso(),
        "tool": f"roxlib {__version__}",
        "engagement": {
            "id": engagement.engagement_id,
            "name": engagement.name,
            "client": engagement.client,
            "lead_operator": engagement.operator,
            "status": status,
        },
        "emergency_stopped": auth.emergency_stopped,
        "open_findings": {"total": len(open_findings), "by_assignee": dict(f_by)},
        "outstanding_cleanup": {"total": len(outstanding), "by_assignee": dict(c_by)},
        "unassigned": {
            "findings": len(f_by.get(_UNASSIGNED, [])),
            "cleanup": len(c_by.get(_UNASSIGNED, [])),
        },
        "ledger": {"status": v.state.value, "operations": v.records},
    }


def format_handover(data: Dict[str, Any]) -> str:
    eng = data["engagement"]
    lines: List[str] = [
        f"ENGAGEMENT HANDOVER — {eng['name']}",
        "",
        f"Client:        {eng['client'] or '-'}",
        f"Lead operator: {eng['lead_operator'] or '-'}",
        f"Status:        {eng['status']}",
    ]
    if data["emergency_stopped"]:
        lines.append("** EMERGENCY STOP IS ACTIVE — scope checks are failing until resumed. **")
    lines += [
        f"Ledger:        {data['ledger']['status']} ({data['ledger']['operations']} operations)",
        "",
        f"OPEN FINDINGS ({data['open_findings']['total']})",
    ]
    if not data["open_findings"]["by_assignee"]:
        lines.append("  none")
    for who, items in sorted(data["open_findings"]["by_assignee"].items()):
        lines.append(f"  {who}:")
        for f in items:
            lines.append(f"    [{f['severity'].upper()}] {f['title']} ({f['status']}) {f['id'][:12]}")
    lines += ["", f"OUTSTANDING CLEANUP ({data['outstanding_cleanup']['total']})"]
    if not data["outstanding_cleanup"]["by_assignee"]:
        lines.append("  none")
    for who, items in sorted(data["outstanding_cleanup"]["by_assignee"].items()):
        lines.append(f"  {who}:")
        for c in items:
            lines.append(f"    {c['change_type']}: {c['description']} ({c['status']}) {c['id'][:12]}")
    lines += [
        "",
        f"UNASSIGNED: {data['unassigned']['findings']} finding(s), "
        f"{data['unassigned']['cleanup']} cleanup item(s) need an owner.",
    ]
    return "\n".join(lines) + "\n"
