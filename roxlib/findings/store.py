"""The finding store: a local set of engagement findings with deduplication,
status lifecycle, evidence links and retest tracking.

Storage::

    <workdir>/findings.jsonl    one JSON record per finding

Every mutation is expressed as a function that is applied to the *current
on-disk* row inside a single locked critical section (read → apply → persist),
so concurrent sessions preserve each other's unrelated fields and counter
increments are applied exactly once. An optional ``guard`` is checked inside the
lock to reject a stale engagement handle before any write; an optional
``on_event`` mirrors each change to the hash-chained ledger.
"""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable, List, Optional, Tuple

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

# A pending mutation: (row_id, fn) where fn(current_row_or_None) -> new_row.
Mutation = Tuple[str, Callable[[Optional[Finding]], Finding]]


@dataclass
class FindingStore:
    """Tracks findings for one engagement."""

    path: str
    engagement_id: str = ""
    on_event: Optional[Callable[[str, str], None]] = None
    guard: Optional[Callable[[], None]] = None
    _items: List[Finding] = field(default_factory=list, repr=False)
    _pending: List[Mutation] = field(default_factory=list, repr=False)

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

    def _rewrite(self) -> None:
        """Apply queued mutations to the current on-disk rows, under the lock.

        Read-validate-modify-persist happens in one locked critical section on
        the latest disk state, so a mutation changes only its own row and only
        the fields its function sets — it never rolls back a concurrent edit to
        another row or another field, and counter increments are exact.
        """
        with file_lock(self.path):
            if self.guard is not None:
                self.guard()  # reject a stale engagement handle before writing
            disk = {it.id: it for it in self._read_file()}
            for rid, fn in self._pending:
                disk[rid] = fn(disk.get(rid))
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

    def _apply(self, row_id: str, fn: Callable[[Optional[Finding]], Finding]) -> Finding:
        self._pending.append((row_id, fn))
        self._rewrite()
        return self.get(row_id)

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
        """Add a finding. By default, an identical issue (same normalised title +
        affected asset) is merged into the existing one rather than duplicated."""
        if not title:
            raise FindingError("a finding needs a title")
        if severity not in SEVERITIES:
            raise FindingError(f"unknown severity {severity!r}; expected one of {SEVERITIES}")
        if status not in _STATUS_VALUES:
            raise FindingError(f"unknown status {status!r}; expected one of {_STATUS_VALUES}")

        self._load()
        key = dedup_key(title, affected)
        if dedup:
            match = next((f for f in self._items if f.dedup_key == key), None)
            if match is not None:
                new_eids = list(evidence_ids or [])

                def merge_dup(cur: Optional[Finding]) -> Finding:
                    base = cur if cur is not None else match
                    eids = list(base.evidence_ids)
                    for eid in new_eids:
                        if eid not in eids:
                            eids.append(eid)
                    return replace(base, occurrences=base.occurrences + 1,
                                   evidence_ids=eids, updated_at=_now_iso())

                res = self._apply(match.id, merge_dup)
                self._emit("finding_duplicate_merged", f"{res.id} {res.title} (x{res.occurrences})")
                return res

        now = _now_iso()
        f = Finding(
            id=uuid.uuid4().hex, engagement_id=self.engagement_id, title=title,
            created_at=now, updated_at=now, severity=severity, status=status,
            affected=affected, description=description, recommendation=recommendation,
            cvss=cvss, cwe=cwe, evidence_ids=list(evidence_ids or []),
            tags=list(tags or []), dedup_key=key, note=note,
        )
        res = self._apply(f.id, lambda cur: f)
        self._emit("finding_added", f"{res.id} {res.severity} {res.title}")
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

    # -- transitions (each applied to the current on-disk row) ------------
    def set_status(self, finding_id: str, status: str, *, by: str = "") -> Finding:
        if status not in _STATUS_VALUES:
            raise FindingError(f"unknown status {status!r}; expected one of {_STATUS_VALUES}")
        self._load()
        f = self.get(finding_id)
        res = self._apply(f.id, lambda cur: replace(cur if cur is not None else f,
                                                     status=status, updated_at=_now_iso()))
        self._emit("finding_status_changed", f"{res.id} -> {status}{f' by {by}' if by else ''}")
        return res

    def assign(self, finding_id: str, assignee: str, *, by: str = "") -> Finding:
        self._load()
        f = self.get(finding_id)
        res = self._apply(f.id, lambda cur: replace(cur if cur is not None else f,
                                                     assignee=assignee, updated_at=_now_iso()))
        self._emit("finding_assigned", f"{res.id} -> {assignee or 'unassigned'}")
        return res

    def link_evidence(self, finding_id: str, evidence_id: str) -> Finding:
        self._load()
        f = self.get(finding_id)

        def fn(cur: Optional[Finding]) -> Finding:
            base = cur if cur is not None else f
            if evidence_id in base.evidence_ids:
                return base
            return replace(base, evidence_ids=base.evidence_ids + [evidence_id], updated_at=_now_iso())

        res = self._apply(f.id, fn)
        self._emit("finding_evidence_linked", f"{res.id} <- {evidence_id}")
        return res

    def retest(self, finding_id: str, outcome: str, *, by: str = "", note: Optional[str] = None) -> Finding:
        if outcome not in RETEST_OUTCOMES:
            raise FindingError(f"unknown retest outcome {outcome!r}; expected one of {RETEST_OUTCOMES}")
        self._load()
        f = self.get(finding_id)
        rr = RetestResult(at=_now_iso(), outcome=outcome, by=by, note=note)

        def fn(cur: Optional[Finding]) -> Finding:
            base = cur if cur is not None else f
            status = base.status
            if outcome == "remediated":
                status = FindingStatus.REMEDIATED.value
            elif outcome == "still_vulnerable":
                status = FindingStatus.CONFIRMED.value
            return replace(base, retests=base.retests + [rr], status=status, updated_at=_now_iso())

        res = self._apply(f.id, fn)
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
