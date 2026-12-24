"""Collect an engagement's state into one normalised, serialisable structure
that the renderers turn into deliverables.

Free-text fields (descriptions, recommendations, notes, reasons) are passed
through the evidence redactor when ``redact=True``; evidence blobs themselves are
never included — only their metadata.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from ..evidence.redaction import redact_text

if TYPE_CHECKING:
    from ..engagement import Engagement


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _r(text: Optional[str], redact: bool) -> Optional[str]:
    if text and redact:
        return redact_text(text)
    return text


def collect(engagement: "Engagement", *, redact: bool = False) -> Dict[str, Any]:
    """Gather the full engagement record into a report-data dictionary."""
    from .. import __version__

    auth = engagement.authorization
    ad = auth.to_dict()
    v = engagement.verify_detailed()

    findings: List[Dict[str, Any]] = []
    for f in engagement.findings.list():
        findings.append({
            "id": f.id,
            "title": _r(f.title, redact),
            "severity": f.severity,
            "status": f.status,
            "affected": f.affected,
            "description": _r(f.description, redact),
            "recommendation": _r(f.recommendation, redact),
            "cvss": f.cvss,
            "cwe": f.cwe,
            "occurrences": f.occurrences,
            "evidence_ids": list(f.evidence_ids),
            "tags": list(f.tags),
            "note": _r(f.note, redact),
            "retests": [
                {"at": r.at, "outcome": r.outcome, "by": r.by, "note": _r(r.note, redact)}
                for r in f.retests
            ],
        })

    evidence: List[Dict[str, Any]] = []
    for e in engagement.evidence.list():
        evidence.append({
            "id": e.id,
            "filename": e.original_filename,
            "classification": e.classification,
            "size": e.size,
            "sha256": e.sha256,
            "acquired_at": e.acquired_at,
            "operator": e.operator,
            "encrypted": e.encrypted,
            "duplicate_of": e.duplicate_of,
            "description": _r(e.description, redact),
        })

    cleanup: List[Dict[str, Any]] = []
    for c in engagement.cleanup.list():
        cleanup.append({
            "id": c.id,
            "description": _r(c.description, redact),
            "change_type": c.change_type,
            "target": c.target,
            "status": c.status,
            "mandatory": c.mandatory,
            "requires_verification": c.requires_verification(),
            "waived_reason": _r(c.waived_reason, redact),
        })

    return {
        "generated_at": _now_iso(),
        "tool": f"roxlib {__version__}",
        "redacted": redact,
        "engagement": {
            "id": engagement.engagement_id,
            "name": engagement.name,
            "client": engagement.client,
            "operator": engagement.operator,
            "created_at": engagement.created_at,
            "closed_at": engagement.closed_at,
            "active": auth.is_active(),
            "emergency_stopped": auth.emergency_stopped,
            "stop_reason": _r(ad.get("stop_reason"), redact),
        },
        "authorization": {
            "assets": ad.get("assets", []),
            "exclusions": ad.get("exclusions", []),
            "starts": ad.get("starts"),
            "expires": ad.get("expires"),
            "windows": ad.get("windows", []),
            "strict": ad.get("strict"),
            "authorization_ref": ad.get("authorization_ref"),
        },
        "findings": {"summary": engagement.findings.summary(), "items": findings},
        "evidence": {"count": len(evidence), "items": evidence},
        "cleanup": {"summary": engagement.cleanup.summary(), "items": cleanup},
        "ledger": {"status": v.state.value, "operations": v.records, "verified": v.ok},
    }
