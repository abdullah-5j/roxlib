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

import getpass
import hashlib
import json
import os
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .._locking import create_exclusive, file_lock, read_text_retry
from .._logging import get_run_id
from ..exceptions import LedgerDurabilityError, LedgerError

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


class _ChainProblem(Exception):
    """Internal: a single ledger line failed validation. Carries the precise
    :class:`LedgerState` and a human message so verification can report it and
    the append path can refuse with the same rule (one source of truth)."""

    def __init__(self, state: "LedgerState", message: str) -> None:
        self.state = state
        self.message = message
        super().__init__(message)


def _validate_line(line: str, prev: str, idx: int, engagement_id: str) -> "OperationRecord":
    """Validate one ledger line against ``prev`` (the expected previous hash),
    returning the parsed :class:`OperationRecord` or raising :class:`_ChainProblem`.

    Shared by verification and the append path so their notions of a "valid
    chain" cannot drift. A different, non-empty ``engagement_id`` is rejected;
    an absent/unbound id on either side is allowed (legacy policy).
    """
    try:
        obj = json.loads(line)
    except ValueError as e:
        raise _ChainProblem(LedgerState.MALFORMED, f"line {idx}: {e}") from e
    if not isinstance(obj, dict):
        raise _ChainProblem(LedgerState.MALFORMED, f"line {idx}: not a JSON object")
    try:
        rec = OperationRecord(**obj)
    except TypeError as e:
        raise _ChainProblem(LedgerState.MALFORMED, f"line {idx}: {e}") from e
    if not rec.hash or rec.prev_hash != prev or rec.compute_hash() != rec.hash:
        raise _ChainProblem(LedgerState.INCONSISTENT, f"hash chain breaks at line {idx}")
    if engagement_id and rec.engagement_id and rec.engagement_id != engagement_id:
        raise _ChainProblem(
            LedgerState.INCONSISTENT,
            f"line {idx} belongs to a different engagement ({rec.engagement_id})",
        )
    return rec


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

    def _read_validated_tip(self) -> Optional[Tuple[str, bool]]:
        """Validate the existing on-disk chain **without creating or mutating**
        anything, returning the append tip or refusing.

        Returns ``(last_hash, needs_delimiter)`` for a valid non-empty chain, or
        ``None`` when the file is absent or **genuinely empty** (whitespace-only),
        so the caller may start a new chain. ``needs_delimiter`` is ``True`` when
        the final record is complete but not newline-terminated.

        Raises :class:`LedgerError` on a damaged, unreadable, or foreign chain —
        never silently starting a new chain over existing data. An apparently
        empty text read is reconciled against the authoritative bytes on disk:
        a genuinely empty/whitespace file yields ``None``, but an empty read of a
        file whose bytes are non-empty is treated as a transient anomaly (bounded
        re-read) and, if unresolved, refused. Runs under the caller's lock.
        """
        p = Path(self.path)
        raw: Optional[str] = None
        confirm_err: Optional[OSError] = None
        for _ in range(5):
            try:
                candidate = read_text_retry(p)
            except (OSError, UnicodeDecodeError) as e:
                raise LedgerError(
                    f"refusing to append: the existing ledger at {self.path} is "
                    f"unreadable ({e.__class__.__name__}); not starting a new chain"
                ) from e
            if candidate is None:
                time.sleep(0.01)
                continue  # transient "missing" read; retry rather than restart
            if candidate.strip() != "":
                raw = candidate
                break  # we have content to validate
            # An empty/whitespace text read: confirm against the authoritative
            # bytes. Only a genuinely empty/whitespace file may start a new chain;
            # an empty read of a non-empty file is a transient anomaly. A FAILED
            # confirming read is NOT evidence of emptiness — retry, and never let
            # it justify a GENESIS restart.
            try:
                data = p.read_bytes()
            except OSError as e:
                confirm_err = e
                time.sleep(0.01)
                continue  # inconclusive; a failed read proves nothing about emptiness
            if data.strip() == b"":
                return None  # genuinely empty / whitespace-only
            time.sleep(0.01)  # bytes are non-empty but text read came back empty
        if raw is None:
            raise LedgerError(
                f"refusing to append: the ledger at {self.path} exists but could "
                f"not be confirmed empty or read positively; not starting a new chain"
            ) from confirm_err
        ends_with_newline = raw.endswith("\n") or raw.endswith("\r")
        lines = [ln for ln in raw.splitlines() if ln.strip()]
        prev = GENESIS
        for idx, line in enumerate(lines, start=1):
            try:
                rec = _validate_line(line, prev, idx, self.engagement_id)
            except _ChainProblem as problem:
                raise LedgerError(
                    f"refusing to append: {problem.message}; not continuing a "
                    f"broken or foreign chain (use verify_detailed() to inspect)"
                ) from problem
            prev = rec.hash
        return prev, (not ends_with_newline)

    def _chain_tip_for_append(self) -> Tuple[str, bool]:
        """Establish a safe point to append, or refuse.

        Returns ``(prev_hash, needs_delimiter)``. A **missing** file (settled by an
        exclusive create, not ``Path.exists``/a single read, so a transient false
        "missing" lookup can never restart a chain inside an existing file) or a
        **genuinely empty** file starts a new chain ``(GENESIS, False)``; a **valid**
        existing chain yields its tip. A damaged, unreadable, or foreign chain
        raises :class:`LedgerError` and nothing is mutated. Runs under the lock.
        """
        # Authoritative existence probe: atomically create the file iff absent.
        # Success => it truly did not exist => a new chain is safe. A file-exists
        # conflict => it exists and must be read positively. (create_exclusive
        # lives in _locking so an fsync probe that patches this module's `os`
        # does not also intercept this existence check.)
        try:
            if create_exclusive(self.path):
                return GENESIS, False  # brand-new empty file we just created
        except OSError as e:
            raise LedgerError(
                f"refusing to append: cannot establish the state of the ledger at "
                f"{self.path} ({e.__class__.__name__}); not starting a new chain"
            ) from e
        tip = self._read_validated_tip()
        if tip is None:
            return GENESIS, False  # exists but genuinely empty
        return tip

    def ensure_appendable(self) -> None:
        """Raise :class:`LedgerError` if a pre-existing on-disk problem (torn,
        malformed, unreadable, or foreign chain) would make the next append
        refuse. Does **not** create or mutate the ledger, and does not create the
        file merely to inspect it; a missing or genuinely empty ledger is
        appendable. Use this to refuse a dependent commit (e.g. closing an
        engagement) *before* persisting state that a failed append shouldn't
        strand. Runs under the same coordination lock as the append path.
        """
        with self._lock:
            with file_lock(self.lock_path or self.path):
                if self.guard is not None:
                    self.guard()
                # Settle existence authoritatively via stat (not a single, possibly
                # false, Path.exists): a genuine FileNotFoundError means a new
                # engagement with no ledger yet (appendable); any other stat error
                # is inconclusive and must refuse, never be read as "missing".
                try:
                    os.stat(self.path)
                except FileNotFoundError:
                    return  # genuinely missing -> a first append is valid
                except OSError as e:
                    raise LedgerError(
                        f"refusing: cannot establish the state of the ledger at "
                        f"{self.path} ({e.__class__.__name__}); not assuming it is absent"
                    ) from e
                # The file exists: validate with the same semantics as the append
                # path. Raises LedgerError on known damage; None/tuple are both fine.
                self._read_validated_tip()

    def _commit(self, rec: OperationRecord) -> OperationRecord:
        rec.engagement_id = self.engagement_id
        sync_error: Optional[OSError] = None
        with self._lock:
            with file_lock(self.lock_path or self.path):
                if self.guard is not None:
                    self.guard()  # reject a stale engagement handle before recording
                # Validate the on-disk chain under the lock and refuse to append to
                # a damaged ledger. disk truth, not memory.
                rec.prev_hash, needs_delimiter = self._chain_tip_for_append()
                rec.hash = rec.compute_hash()
                with Path(self.path).open("a", encoding="utf-8") as f:
                    if needs_delimiter:
                        # The final on-disk record is complete but not newline-
                        # terminated; separate it so two JSON objects never merge.
                        f.write("\n")
                    f.write(json.dumps(asdict(rec), default=str) + "\n")
                    # A write/flush failure here propagates as its original error
                    # (refusal vs. uncertain is the caller's to reconcile on reopen;
                    # we never claim the row is absent once output has started).
                    f.flush()
                    try:
                        os.fsync(f.fileno())
                    except AttributeError:
                        pass  # no real fileno (e.g. a non-file stream): best-effort
                    except OSError as e:
                        # Write + flush completed; only durability is unconfirmed.
                        # Keep the row (reflected once below) and signal the caller
                        # after both locks are released.
                        sync_error = e
                self._records.append(rec)  # reflect the flushed row once
        if sync_error is not None:
            raise LedgerDurabilityError(rec) from sync_error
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
                rec = _validate_line(line, prev, idx, self.engagement_id)
            except _ChainProblem as problem:
                return VerificationResult(problem.state, count, bad_line=idx, error=problem.message)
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
