"""Cleanup item model and lifecycle states.

A *cleanup item* is an authorized temporary change an operator made during an
engagement (an added test account, a dropped file, a changed config, a started
service) that must be reversed — and accounted for — before the engagement can
be considered closed.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Optional

# Common kinds of temporary change. Free-form; these are conventional values.
CHANGE_TYPES = ("account", "file", "config", "service", "artifact", "registry", "other")


class CleanupStatus(str, Enum):
    """Where a cleanup item is in its lifecycle."""

    PENDING = "pending"        # registered, change still in place
    RESTORED = "restored"      # change reversed (may still need verification)
    VERIFIED = "verified"      # restoration independently confirmed
    WAIVED = "waived"          # residual change explicitly accepted, with a reason


@dataclass
class CleanupItem:
    """One authorized temporary change and its restoration status."""

    id: str
    engagement_id: str
    description: str
    owner: str
    created_at: str
    change_type: str = "other"
    target: str = ""
    mandatory: bool = True
    verify_required: bool = False
    assignee: str = ""
    status: str = CleanupStatus.PENDING.value
    restored_at: Optional[str] = None
    restored_by: Optional[str] = None
    verified_at: Optional[str] = None
    verified_by: Optional[str] = None
    waived_reason: Optional[str] = None
    waived_by: Optional[str] = None
    note: Optional[str] = None

    # -- lifecycle predicates --------------------------------------------
    def is_closed(self) -> bool:
        """True when this item no longer needs action.

        VERIFIED and WAIVED are always closed. A RESTORED item is closed only if
        it did not require a separate verification step.
        """
        if self.status in (CleanupStatus.VERIFIED.value, CleanupStatus.WAIVED.value):
            return True
        if self.status == CleanupStatus.RESTORED.value:
            return not self.verify_required
        return False

    def requires_verification(self) -> bool:
        return self.status == CleanupStatus.RESTORED.value and self.verify_required

    def is_outstanding(self) -> bool:
        """A mandatory item that is not yet closed blocks engagement closure."""
        return self.mandatory and not self.is_closed()

    # -- serialization ----------------------------------------------------
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "engagement_id": self.engagement_id,
            "description": self.description,
            "owner": self.owner,
            "created_at": self.created_at,
            "change_type": self.change_type,
            "target": self.target,
            "mandatory": self.mandatory,
            "verify_required": self.verify_required,
            "assignee": self.assignee,
            "status": self.status,
            "restored_at": self.restored_at,
            "restored_by": self.restored_by,
            "verified_at": self.verified_at,
            "verified_by": self.verified_by,
            "waived_reason": self.waived_reason,
            "waived_by": self.waived_by,
            "note": self.note,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "CleanupItem":
        return cls(
            id=str(d["id"]),
            engagement_id=str(d.get("engagement_id", "")),
            description=str(d.get("description", "")),
            owner=str(d.get("owner", "")),
            created_at=str(d.get("created_at", "")),
            change_type=str(d.get("change_type", "other")),
            target=str(d.get("target", "")),
            mandatory=bool(d.get("mandatory", True)),
            verify_required=bool(d.get("verify_required", False)),
            assignee=str(d.get("assignee", "")),
            status=str(d.get("status", CleanupStatus.PENDING.value)),
            restored_at=d.get("restored_at"),
            restored_by=d.get("restored_by"),
            verified_at=d.get("verified_at"),
            verified_by=d.get("verified_by"),
            waived_reason=d.get("waived_reason"),
            waived_by=d.get("waived_by"),
            note=d.get("note"),
        )
