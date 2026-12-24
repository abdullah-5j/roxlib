"""Finding model: severity, status lifecycle, evidence links, and retests."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

SEVERITIES = ("info", "low", "medium", "high", "critical")
RETEST_OUTCOMES = ("remediated", "still_vulnerable", "not_tested")


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return SEVERITIES.index(self.value)


class FindingStatus(str, Enum):
    OPEN = "open"                    # reported, not yet confirmed
    CONFIRMED = "confirmed"          # validated / reproduced
    REMEDIATED = "remediated"        # fixed and confirmed by retest
    ACCEPTED_RISK = "accepted_risk"  # client accepts without remediation
    FALSE_POSITIVE = "false_positive"


# Statuses that still need attention in a deliverable.
OPEN_STATUSES = (FindingStatus.OPEN.value, FindingStatus.CONFIRMED.value)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def dedup_key(title: str, affected: str) -> str:
    """Normalised key used to detect the same issue reported twice."""
    def norm(s: str) -> str:
        return re.sub(r"\s+", " ", (s or "").strip().lower())
    return f"{norm(title)}|{norm(affected)}"


@dataclass
class RetestResult:
    at: str
    outcome: str
    by: str = ""
    note: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {"at": self.at, "outcome": self.outcome, "by": self.by, "note": self.note}

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "RetestResult":
        return cls(at=str(d.get("at", "")), outcome=str(d.get("outcome", "")),
                   by=str(d.get("by", "")), note=d.get("note"))


@dataclass
class Finding:
    """One assessment finding and its lifecycle state."""

    id: str
    engagement_id: str
    title: str
    created_at: str
    updated_at: str
    severity: str = Severity.MEDIUM.value
    status: str = FindingStatus.OPEN.value
    affected: str = ""
    description: str = ""
    recommendation: str = ""
    cvss: Optional[float] = None
    cwe: Optional[str] = None
    evidence_ids: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    assignee: str = ""
    occurrences: int = 1
    dedup_key: str = ""
    retests: List[RetestResult] = field(default_factory=list)
    note: Optional[str] = None

    def is_open(self) -> bool:
        return self.status in OPEN_STATUSES

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "engagement_id": self.engagement_id,
            "title": self.title,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "severity": self.severity,
            "status": self.status,
            "affected": self.affected,
            "description": self.description,
            "recommendation": self.recommendation,
            "cvss": self.cvss,
            "cwe": self.cwe,
            "evidence_ids": list(self.evidence_ids),
            "tags": list(self.tags),
            "assignee": self.assignee,
            "occurrences": self.occurrences,
            "dedup_key": self.dedup_key,
            "retests": [r.to_dict() for r in self.retests],
            "note": self.note,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Finding":
        return cls(
            id=str(d["id"]),
            engagement_id=str(d.get("engagement_id", "")),
            title=str(d.get("title", "")),
            created_at=str(d.get("created_at", "")),
            updated_at=str(d.get("updated_at", d.get("created_at", ""))),
            severity=str(d.get("severity", Severity.MEDIUM.value)),
            status=str(d.get("status", FindingStatus.OPEN.value)),
            affected=str(d.get("affected", "")),
            description=str(d.get("description", "")),
            recommendation=str(d.get("recommendation", "")),
            cvss=d.get("cvss"),
            cwe=d.get("cwe"),
            evidence_ids=list(d.get("evidence_ids", []) or []),
            tags=list(d.get("tags", []) or []),
            assignee=str(d.get("assignee", "")),
            occurrences=int(d.get("occurrences", 1)),
            dedup_key=str(d.get("dedup_key", "")),
            retests=[RetestResult.from_dict(r) for r in (d.get("retests", []) or [])],
            note=d.get("note"),
        )
