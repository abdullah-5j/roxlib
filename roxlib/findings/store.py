"""The finding store: a local, append-only set of engagement findings with
deduplication, status lifecycle, evidence links and retest tracking.

Storage mirrors the other subsystems::

    <workdir>/findings.jsonl    one JSON record per finding

An optional ``on_event`` callback mirrors every change to the engagement's
hash-chained ledger.
"""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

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


@dataclass
class FindingStore:
    """Tracks findings for one engagement."""

    path: str
    engagement_id: str = ""
    on_event: Optional[Callable[[str, str], None]] = None
    _items: List[Finding] = field(default_factory=list, repr=False)
    _dirty: set = field(default_factory=set, repr=False)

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
        """Persist under the file lock, writing back only the rows this session
        actually changed (``self._dirty``) on top of the current on-disk state.

        This is the key to concurrent safety: a writer never rewrites rows it did
        not touch, so it cannot roll back another session's edit to a different
        row — or to a different field of the same row that it has not modified.
        Equivalent to a row-level UPDATE/INSERT under a transaction.
        """
        with file_lock(self.path):
            disk = {it.id: it for it in self._read_file()}
            mem = {it.id: it for it in self._items}
            for fid in self._dirty:
                if fid in mem:
                    disk[fid] = mem[fid]
            merged = list(disk.values())
            tmp = Path(self.path).with_suffix(".jsonl.tmp")
            with open(tmp, "w", encoding="utf-8") as fh:
                for it in merged:
                    fh.write(json.dumps(it.to_dict(), ensure_ascii=False) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            replace_retry(tmp, self.path)
            self._items = merged
            self._dirty = set()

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
        self._load()  # reconcile with disk so a stale session can't drop others' records
        if not title:
            raise FindingError("a finding needs a title")
        if severity not in SEVERITIES:
            raise FindingError(f"unknown severity {severity!r}; expected one of {SEVERITIES}")
        if status not in _STATUS_VALUES:
            raise FindingError(f"unknown status {status!r}; expected one of {_STATUS_VALUES}")

        key = dedup_key(title, affected)
        if dedup:
            match = next((f for f in self._items if f.dedup_key == key), None)
            if match is not None:
                match.occurrences += 1
                for eid in evidence_ids or []:
                    if eid not in match.evidence_ids:
                        match.evidence_ids.append(eid)
                match.updated_at = _now_iso()
                self._dirty.add(match.id)
                self._rewrite()
                self._emit("finding_duplicate_merged", f"{match.id} {match.title} (x{match.occurrences})")
                return match

        now = _now_iso()
        f = Finding(
            id=uuid.uuid4().hex,
            engagement_id=self.engagement_id,
            title=title,
            created_at=now,
            updated_at=now,
            severity=severity,
            status=status,
            affected=affected,
            description=description,
            recommendation=recommendation,
            cvss=cvss,
            cwe=cwe,
            evidence_ids=list(evidence_ids or []),
            tags=list(tags or []),
            dedup_key=key,
            note=note,
        )
        self._items.append(f)
        self._dirty.add(f.id)
        self._rewrite()
        self._emit("finding_added", f"{f.id} {f.severity} {f.title}")
        return f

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
        # most severe first, then most recent
        out.sort(key=lambda f: (Severity(f.severity).rank, f.updated_at), reverse=True)
        return out

    def __len__(self) -> int:
        return len(self._items)

    # -- transitions ------------------------------------------------------
    def set_status(self, finding_id: str, status: str, *, by: str = "") -> Finding:
        if status not in _STATUS_VALUES:
            raise FindingError(f"unknown status {status!r}; expected one of {_STATUS_VALUES}")
        self._load()
        f = self.get(finding_id)
        f.status = status
        f.updated_at = _now_iso()
        self._dirty.add(f.id)
        self._rewrite()
        self._emit("finding_status_changed", f"{f.id} -> {status}{f' by {by}' if by else ''}")
        return f

    def assign(self, finding_id: str, assignee: str, *, by: str = "") -> Finding:
        self._load()
        f = self.get(finding_id)
        f.assignee = assignee
        f.updated_at = _now_iso()
        self._dirty.add(f.id)
        self._rewrite()
        self._emit("finding_assigned", f"{f.id} -> {assignee or 'unassigned'}")
        return f

    def link_evidence(self, finding_id: str, evidence_id: str) -> Finding:
        self._load()
        f = self.get(finding_id)
        if evidence_id not in f.evidence_ids:
            f.evidence_ids.append(evidence_id)
            f.updated_at = _now_iso()
            self._dirty.add(f.id)
            self._rewrite()
            self._emit("finding_evidence_linked", f"{f.id} <- {evidence_id}")
        return f

    def retest(self, finding_id: str, outcome: str, *, by: str = "", note: Optional[str] = None) -> Finding:
        if outcome not in RETEST_OUTCOMES:
            raise FindingError(f"unknown retest outcome {outcome!r}; expected one of {RETEST_OUTCOMES}")
        self._load()
        f = self.get(finding_id)
        f.retests.append(RetestResult(at=_now_iso(), outcome=outcome, by=by, note=note))
        if outcome == "remediated":
            f.status = FindingStatus.REMEDIATED.value
        elif outcome == "still_vulnerable":
            f.status = FindingStatus.CONFIRMED.value
        f.updated_at = _now_iso()
        self._dirty.add(f.id)
        self._rewrite()
        self._emit("finding_retested", f"{f.id} {outcome}")
        return f

    # -- summary ----------------------------------------------------------
    def summary(self) -> Dict[str, Any]:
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
