"""The finding store: a local set of engagement findings with deduplication,
status lifecycle, evidence links and retest tracking.

Storage::

    <workdir>/findings.jsonl    one JSON record per finding

Each mutation is a function of the *current on-disk rows*, run inside one locked
critical section (read → decide → apply → persist). Deciding insert-vs-merge, and
reading a counter to increment, both happen on the latest state under the lock, so
concurrent sessions converge correctly and increments are exact. A mutation is
scoped to its own call and discarded on any exception, so a failed write is never
replayed by a later one. An optional ``guard`` rejects a stale engagement handle
inside the lock before any write; an optional ``on_event`` mirrors each change to
the hash-chained ledger.
"""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable, Dict, List, Optional

from .._locking import file_lock, read_text_retry, replace_retry
from ..exceptions import FindingError
from .models import (
    RETEST_OUTCOMES,
    SEVERITIES,
    Finding,
    FindingStatus,
    RetestResult,
    Severity,
    _now_iso,
    dedup_key,
)

_STATUS_VALUES = tuple(s.value for s in FindingStatus)

# A pending mutation: given the current {id: row} map, mutate it in place and
# return the id of the row it created or changed.
Mutation = Callable[[Dict[str, Finding]], str]


@dataclass
class FindingStore:
    """Tracks findings for one engagement."""

    path: str
    engagement_id: str = ""
    on_event: Optional[Callable[[str, str], None]] = None
    guard: Optional[Callable[[], None]] = None
    lock_path: str = ""  # shared engagement-level coordination lock (falls back to own file)
    _items: List[Finding] = field(default_factory=list, repr=False)
    _pending: List[Mutation] = field(default_factory=list, repr=False)

    def _lock(self) -> str:
        return self.lock_path or self.path

    def __post_init__(self) -> None:
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._load()

    # -- persistence ------------------------------------------------------
    def _read_file(self) -> List[Finding]:
        text = read_text_retry(self.path)
        if text is None:
            return []
        out: List[Finding] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                out.append(Finding.from_dict(json.loads(line)))
            except (json.JSONDecodeError, KeyError) as exc:
                raise FindingError(f"corrupt findings log: {exc}") from exc
        return out

    def _load(self) -> None:
        self._items = self._read_file()

    def _rewrite(self) -> Optional[str]:
        """Apply the queued mutation(s) to current on-disk rows, under the lock."""
        affected: Optional[str] = None
        with file_lock(self._lock()):
            if self.guard is not None:
                self.guard()  # reject a stale engagement handle before any write
            disk = {it.id: it for it in self._read_file()}
            for fn in self._pending:
                affected = fn(disk)
            merged = list(disk.values())
            tmp = Path(self.path).with_suffix(".jsonl.tmp")
            with open(tmp, "w", encoding="utf-8") as fh:
                for it in merged:
                    fh.write(json.dumps(it.to_dict(), ensure_ascii=False) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            replace_retry(tmp, self.path)
            self._items = merged
            self._pending = []
        return affected

    def _apply(self, fn: Mutation) -> Finding:
        """Run exactly this one mutation; discard it if the write fails (no replay)."""
        self._pending = [fn]
        try:
            affected = self._rewrite()
        except BaseException:
            self._pending = []
            raise
        assert affected is not None
        return self.get(affected)

    def _emit(self, action: str, note: str) -> None:
        if self.on_event is not None:
            self.on_event(action, note)

    # -- adding -----------------------------------------------------------
    def add(
        self,
        title: str,
        *,
        severity: str = Severity.MEDIUM.value,
        status: str = FindingStatus.OPEN.value,
        affected: str = "",
        description: str = "",
        recommendation: str = "",
        cvss: Optional[float] = None,
        cwe: Optional[str] = None,
        evidence_ids: Optional[List[str]] = None,
        tags: Optional[List[str]] = None,
        note: Optional[str] = None,
        dedup: bool = True,
    ) -> Finding:
        """Add a finding. With ``dedup`` (default), an identical issue (same
        normalised title + affected asset) is merged into the existing one; the
        insert-vs-merge decision is made on current data inside the write lock."""
        if not title:
            raise FindingError("a finding needs a title")
        if severity not in SEVERITIES:
            raise FindingError(f"unknown severity {severity!r}; expected one of {SEVERITIES}")
        if status not in _STATUS_VALUES:
            raise FindingError(f"unknown status {status!r}; expected one of {_STATUS_VALUES}")

        key = dedup_key(title, affected)
        now = _now_iso()
        new = Finding(
            id=uuid.uuid4().hex, engagement_id=self.engagement_id, title=title,
            created_at=now, updated_at=now, severity=severity, status=status,
            affected=affected, description=description, recommendation=recommendation,
            cvss=cvss, cwe=cwe, evidence_ids=list(evidence_ids or []),
            tags=list(tags or []), dedup_key=key, note=note,
        )
        new_eids = list(evidence_ids or [])

        def fn(disk: Dict[str, Finding]) -> str:
            if dedup:
                match = next((r for r in disk.values() if r.dedup_key == key), None)
                if match is not None:
                    eids = list(match.evidence_ids)
                    for eid in new_eids:
                        if eid not in eids:
                            eids.append(eid)
                    disk[match.id] = replace(match, occurrences=match.occurrences + 1,
                                             evidence_ids=eids, updated_at=_now_iso())
                    return match.id
            disk[new.id] = new
            return new.id

        res = self._apply(fn)
        if res.id == new.id:
            self._emit("finding_added", f"{res.id} {res.severity} {res.title}")
        else:
            self._emit("finding_duplicate_merged", f"{res.id} {res.title} (x{res.occurrences})")
        return res

    # -- queries ----------------------------------------------------------
    def get(self, finding_id: str) -> Finding:
        exact = [f for f in self._items if f.id == finding_id]
        if exact:
            return exact[0]
        prefix = [f for f in self._items if f.id.startswith(finding_id)]
        if len(prefix) == 1:
            return prefix[0]
        if len(prefix) > 1:
            raise FindingError(f"ambiguous finding id prefix {finding_id!r} ({len(prefix)} matches)")
        raise FindingError(f"no such finding: {finding_id}")

    def list(self, *, severity: Optional[str] = None, status: Optional[str] = None) -> List[Finding]:
        out = list(self._items)
        if severity is not None:
            out = [f for f in out if f.severity == severity]
        if status is not None:
            out = [f for f in out if f.status == status]
        out.sort(key=lambda f: (Severity(f.severity).rank, f.updated_at), reverse=True)
        return out

    def __len__(self) -> int:
        return len(self._items)

    # -- transitions (each decided on the current on-disk row) ------------
    def _resolve_id(self, finding_id: str) -> str:
        return self.get(finding_id).id  # resolve a prefix to a full id before locking

    def set_status(self, finding_id: str, status: str, *, by: str = "") -> Finding:
        if status not in _STATUS_VALUES:
            raise FindingError(f"unknown status {status!r}; expected one of {_STATUS_VALUES}")
        self._load()
        fid = self._resolve_id(finding_id)

        def fn(disk: Dict[str, Finding]) -> str:
            base = disk.get(fid)
            if base is None:
                raise FindingError(f"no such finding: {fid}")
            disk[fid] = replace(base, status=status, updated_at=_now_iso())
            return fid

        res = self._apply(fn)
        self._emit("finding_status_changed", f"{res.id} -> {status}{f' by {by}' if by else ''}")
        return res

    def assign(self, finding_id: str, assignee: str, *, by: str = "") -> Finding:
        self._load()
        fid = self._resolve_id(finding_id)

        def fn(disk: Dict[str, Finding]) -> str:
            base = disk.get(fid)
            if base is None:
                raise FindingError(f"no such finding: {fid}")
            disk[fid] = replace(base, assignee=assignee, updated_at=_now_iso())
            return fid

        res = self._apply(fn)
        self._emit("finding_assigned", f"{res.id} -> {assignee or 'unassigned'}")
        return res

    def link_evidence(self, finding_id: str, evidence_id: str) -> Finding:
        self._load()
        fid = self._resolve_id(finding_id)

        def fn(disk: Dict[str, Finding]) -> str:
            base = disk.get(fid)
            if base is None:
                raise FindingError(f"no such finding: {fid}")
            if evidence_id not in base.evidence_ids:
                disk[fid] = replace(base, evidence_ids=base.evidence_ids + [evidence_id],
                                    updated_at=_now_iso())
            return fid

        res = self._apply(fn)
        self._emit("finding_evidence_linked", f"{res.id} <- {evidence_id}")
        return res

    def retest(self, finding_id: str, outcome: str, *, by: str = "", note: Optional[str] = None) -> Finding:
        if outcome not in RETEST_OUTCOMES:
            raise FindingError(f"unknown retest outcome {outcome!r}; expected one of {RETEST_OUTCOMES}")
        self._load()
        fid = self._resolve_id(finding_id)
        rr = RetestResult(at=_now_iso(), outcome=outcome, by=by, note=note)

        def fn(disk: Dict[str, Finding]) -> str:
            base = disk.get(fid)
            if base is None:
                raise FindingError(f"no such finding: {fid}")
            status = base.status
            if outcome == "remediated":
                status = FindingStatus.REMEDIATED.value
            elif outcome == "still_vulnerable":
                status = FindingStatus.CONFIRMED.value
            disk[fid] = replace(base, retests=base.retests + [rr], status=status, updated_at=_now_iso())
            return fid

        res = self._apply(fn)
        self._emit("finding_retested", f"{res.id} {outcome}")
        return res

    # -- summary ----------------------------------------------------------
    def summary(self) -> dict:
        by_severity = {s: 0 for s in SEVERITIES}
        by_status = {s: 0 for s in _STATUS_VALUES}
        for f in self._items:
            by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
            by_status[f.status] = by_status.get(f.status, 0) + 1
        return {
            "total": len(self._items),
            "open": sum(1 for f in self._items if f.is_open()),
            "by_severity": by_severity,
            "by_status": by_status,
        }
