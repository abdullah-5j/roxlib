"""Append-only, hash-chained operation ledger with reliable verification.

Each record stores the event plus who/when and a SHA-256 that chains to the
previous record's hash, so any edit to an earlier line breaks the chain.

Reliability properties (hardened in 0.2.1):

- **Verification reads from disk**, not memory, and returns a structured
  :class:`VerificationResult` with a precise :class:`LedgerState` — a **missing**
  or **empty** ledger is never reported as intact, and a **malformed** record is
  reported with its line number rather than silently skipped.
- **Concurrent writers** on one host are coordinated by an advisory lock, and each
  append re-reads the true previous hash from disk, so the chain stays consistent.
- Records carry the permanent **engagement id** (kept out of the hash for format
  stability); verification flags records that belong to a different engagement.

The hash chain proves *tamper-evidence of the local file*. It is not a signature
and does not prove who wrote a record.
"""

from __future__ import annotations

import contextlib
import getpass
import hashlib
import json
import os
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .._locking import file_lock, read_text_retry
from .._logging import get_run_id

GENESIS = "GENESIS"


class LedgerState(str, Enum):
    VERIFIED = "VERIFIED"
    MISSING = "MISSING"
    EMPTY = "EMPTY"
    MALFORMED = "MALFORMED"
    INCONSISTENT = "INCONSISTENT"
    UNREADABLE = "UNREADABLE"


@dataclass
class VerificationResult:
    state: LedgerState
    records: int = 0
    bad_line: Optional[int] = None
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.state is LedgerState.VERIFIED

    def to_dict(self) -> Dict[str, Any]:
        return {"state": self.state.value, "records": self.records, "bad_line": self.bad_line, "error": self.error}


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
    engagement_id: str = ""
    prev_hash: str = GENESIS
    hash: str = ""

    def payload(self) -> Dict[str, Any]:
        d = asdict(self)
        d.pop("hash", None)
        d.pop("engagement_id", None)  # excluded from the chain for format stability
        return d

    def compute_hash(self) -> str:
        return hashlib.sha256(json.dumps(self.payload(), sort_keys=True, default=str).encode("utf-8")).hexdigest()




@dataclass
class OperationLedger:
    path: str
    engagement_id: str = ""
    session_id: str = ""
    guard: Optional[Callable[[], None]] = None
    lock_path: str = ""  # shared engagement-level coordination lock (falls back to own file)
    _records: List[OperationRecord] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def _run_id(self) -> str:
        return self.session_id or get_run_id() or "-"

    def __post_init__(self) -> None:
        self._records = self._load()

    def _load(self) -> List[OperationRecord]:
        p = Path(self.path)
        if not p.exists():
            return []
        records: List[OperationRecord] = []
        try:
            text = read_text_retry(p)
        except (OSError, UnicodeDecodeError):
            return []  # unreadable on disk; verify_detailed() reports the real state
        if text is None:
            return []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                records.append(OperationRecord(**json.loads(line)))
            except (ValueError, TypeError):
                # Kept out of the in-memory view for resilience; verify() reports it.
                continue
        return records

    def _last_hash_on_disk(self) -> str:
        p = Path(self.path)
        if not p.exists():
            return GENESIS
        last = GENESIS
        try:
            text = read_text_retry(p)
        except (OSError, UnicodeDecodeError):
            return last
        if text is None:
            return last
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                last = str(json.loads(line).get("hash", last))
            except ValueError:
                continue
        return last

    def _commit(self, rec: OperationRecord) -> OperationRecord:
        rec.engagement_id = self.engagement_id
        with self._lock:
            with file_lock(self.lock_path or self.path):
                if self.guard is not None:
                    self.guard()  # reject a stale engagement handle before recording
                rec.prev_hash = self._last_hash_on_disk()  # disk truth, not memory
                rec.hash = rec.compute_hash()
                with Path(self.path).open("a", encoding="utf-8") as f:
                    f.write(json.dumps(asdict(rec), default=str) + "\n")
                    f.flush()
                    with contextlib.suppress(OSError, AttributeError):
                        os.fsync(f.fileno())
                self._records.append(rec)
        return rec

    def record(self, forecast: Any, *, actor: Optional[str] = None, outcome: Optional[str] = None, note: Optional[str] = None) -> OperationRecord:
        """Append a Foresight forecast to the ledger and return the written record."""
        fc = forecast.to_dict() if hasattr(forecast, "to_dict") else dict(forecast)
        return self._commit(OperationRecord(
            ts=datetime.now(timezone.utc).isoformat(),
            actor=actor or _safe_user(),
            run_id=self._run_id(),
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
            run_id=self._run_id(),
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

    def verify_detailed(self) -> VerificationResult:
        """Verify the persisted ledger, returning a structured result.

        A missing/empty ledger is reported as such (never VERIFIED); a malformed or
        chain-broken record is reported with its line number.
        """
        p = Path(self.path)
        if not p.exists():
            return VerificationResult(LedgerState.MISSING, 0, error=f"no ledger at {self.path}")
        try:
            raw = read_text_retry(p) or ""
        except (OSError, UnicodeDecodeError) as e:
            return VerificationResult(LedgerState.UNREADABLE, 0, error=str(e))

        lines = [ln for ln in raw.splitlines() if ln.strip()]
        if not lines:
            return VerificationResult(LedgerState.EMPTY, 0, error="ledger is empty")

        prev = GENESIS
        count = 0
        for idx, line in enumerate(lines, start=1):
            try:
                rec = OperationRecord(**json.loads(line))
            except (ValueError, TypeError) as e:
                return VerificationResult(LedgerState.MALFORMED, count, bad_line=idx, error=f"line {idx}: {e}")
            if rec.prev_hash != prev or rec.compute_hash() != rec.hash:
                return VerificationResult(LedgerState.INCONSISTENT, count, bad_line=idx, error=f"hash chain breaks at line {idx}")
            if self.engagement_id and rec.engagement_id and rec.engagement_id != self.engagement_id:
                return VerificationResult(LedgerState.INCONSISTENT, count, bad_line=idx,
                                          error=f"line {idx} belongs to a different engagement ({rec.engagement_id})")
            prev = rec.hash
            count += 1
        return VerificationResult(LedgerState.VERIFIED, count)

    def verify(self) -> bool:
        """True only if the persisted ledger is intact (VERIFIED)."""
        return self.verify_detailed().ok


def _safe_user() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return "unknown"


__all__ = ["OperationLedger", "OperationRecord", "VerificationResult", "LedgerState", "GENESIS"]
