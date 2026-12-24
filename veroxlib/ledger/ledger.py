"""Append-only, hash-chained operation ledger.

Each record stores the forecast plus who/when, and a SHA-256 that chains to the
previous record's hash. Any edit to an earlier line breaks the chain, so
``verify()`` can prove the log was not altered after the fact — turning an
engagement into a reproducible, auditable record instead of ad-hoc notes.
"""

from __future__ import annotations

import getpass
import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .._logging import get_run_id

GENESIS = "GENESIS"


@dataclass
class OperationRecord:
    ts: str
    actor: str
    run_id: str
    action: str
    technique_ids: List[str]
    score: int
    level: str
    ruleset: str
    forecast: Dict[str, Any]
    outcome: Optional[str] = None
    note: Optional[str] = None
    prev_hash: str = GENESIS
    hash: str = ""

    def payload(self) -> Dict[str, Any]:
        d = asdict(self)
        d.pop("hash", None)
        return d

    def compute_hash(self) -> str:
        return hashlib.sha256(json.dumps(self.payload(), sort_keys=True, default=str).encode("utf-8")).hexdigest()


@dataclass
class OperationLedger:
    path: str
    _records: List[OperationRecord] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._records = self._load()

    def _load(self) -> List[OperationRecord]:
        p = Path(self.path)
        if not p.exists():
            return []
        records: List[OperationRecord] = []
        for line in p.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                records.append(OperationRecord(**json.loads(line)))
            except (ValueError, TypeError):
                continue
        return records

    def _commit(self, rec: OperationRecord) -> OperationRecord:
        """Chain, hash, write and append a record atomically-ish (fsync)."""
        rec.prev_hash = self._records[-1].hash if self._records else GENESIS
        rec.hash = rec.compute_hash()
        path = Path(self.path)
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(asdict(rec), default=str) + "\n")
            f.flush()
            try:
                import os

                os.fsync(f.fileno())
            except (OSError, AttributeError):  # pragma: no cover - best effort durability
                pass
        self._records.append(rec)
        return rec

    def record(self, forecast: Any, *, actor: Optional[str] = None, outcome: Optional[str] = None, note: Optional[str] = None) -> OperationRecord:
        """Append a Foresight forecast to the ledger and return the written record."""
        fc = forecast.to_dict() if hasattr(forecast, "to_dict") else dict(forecast)
        return self._commit(OperationRecord(
            ts=datetime.now(timezone.utc).isoformat(),
            actor=actor or _safe_user(),
            run_id=get_run_id() or "-",
            action=str(fc.get("action", "")),
            technique_ids=[t.get("id", "") for t in fc.get("techniques", [])],
            score=int(fc.get("score", 0)),
            level=str(fc.get("level", "info")),
            ruleset=str(fc.get("ruleset", "")),
            forecast=fc,
            outcome=outcome,
            note=note,
        ))

    def record_event(self, *, action: str, note: Optional[str] = None, actor: Optional[str] = None,
                     target: Optional[str] = None, outcome: Optional[str] = None) -> OperationRecord:
        """Append a non-forecast engagement event (operation, emergency_stop, ...)."""
        payload: Dict[str, Any] = {"event": action}
        if target:
            payload["target"] = target
        return self._commit(OperationRecord(
            ts=datetime.now(timezone.utc).isoformat(),
            actor=actor or _safe_user(),
            run_id=get_run_id() or "-",
            action=action,
            technique_ids=[],
            score=0,
            level="info",
            ruleset="",
            forecast=payload,
            outcome=outcome,
            note=note,
        ))

    def entries(self) -> List[OperationRecord]:
        return list(self._records)

    def verify(self) -> bool:
        """Return True if the hash chain is intact (nothing was altered)."""
        prev = GENESIS
        for rec in self._records:
            if rec.prev_hash != prev or rec.compute_hash() != rec.hash:
                return False
            prev = rec.hash
        return True


def _safe_user() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return "unknown"


__all__ = ["OperationLedger", "OperationRecord", "GENESIS"]
