"""Evidence metadata model."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# Ordered least → most sensitive. Used to validate and to sort export redaction.
CLASSIFICATIONS = ("public", "internal", "confidential", "secret")
DEFAULT_CLASSIFICATION = "confidential"


@dataclass
class Evidence:
    """One stored piece of engagement evidence and its provenance.

    The blob itself lives at ``stored_path`` (relative to the vault root); this
    record is the metadata that makes it accountable: who acquired it, when, its
    integrity hash, and how sensitive it is.
    """

    id: str
    engagement_id: str
    description: str
    original_filename: str
    stored_path: str
    size: int
    sha256: str
    acquired_at: str
    operator: str
    content_type: str = "application/octet-stream"
    classification: str = DEFAULT_CLASSIFICATION
    tags: List[str] = field(default_factory=list)
    finding_ids: List[str] = field(default_factory=list)
    duplicate_of: Optional[str] = None
    encrypted: bool = False
    retain_until: Optional[str] = None
    note: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "engagement_id": self.engagement_id,
            "description": self.description,
            "original_filename": self.original_filename,
            "stored_path": self.stored_path,
            "size": self.size,
            "sha256": self.sha256,
            "acquired_at": self.acquired_at,
            "operator": self.operator,
            "content_type": self.content_type,
            "classification": self.classification,
            "tags": list(self.tags),
            "finding_ids": list(self.finding_ids),
            "duplicate_of": self.duplicate_of,
            "encrypted": self.encrypted,
            "retain_until": self.retain_until,
            "note": self.note,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Evidence":
        return cls(
            id=str(d["id"]),
            engagement_id=str(d.get("engagement_id", "")),
            description=str(d.get("description", "")),
            original_filename=str(d.get("original_filename", "")),
            stored_path=str(d.get("stored_path", "")),
            size=int(d.get("size", 0)),
            sha256=str(d.get("sha256", "")),
            acquired_at=str(d.get("acquired_at", "")),
            operator=str(d.get("operator", "")),
            content_type=str(d.get("content_type", "application/octet-stream")),
            classification=str(d.get("classification", DEFAULT_CLASSIFICATION)),
            tags=list(d.get("tags", []) or []),
            finding_ids=list(d.get("finding_ids", []) or []),
            duplicate_of=d.get("duplicate_of"),
            encrypted=bool(d.get("encrypted", False)),
            retain_until=d.get("retain_until"),
            note=d.get("note"),
        )
