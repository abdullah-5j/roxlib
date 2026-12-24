"""The cleanup tracker: a local, append-only record of authorized temporary
changes, and the gate that keeps an engagement open until they are resolved.

Storage mirrors the evidence vault::

    <workdir>/cleanup.jsonl    one JSON record per cleanup item

Status changes rewrite the file atomically. An optional ``on_event`` callback is
invoked on every change so the engagement can mirror it to the hash-chained
ledger.
"""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .._locking import file_lock, read_text_retry, replace_retry
from ..exceptions import CleanupError
from .models import CHANGE_TYPES, CleanupItem, CleanupStatus

# Given the current {id: item} map, mutate it in place and return the affected id.
Mutation = Callable[[Dict[str, CleanupItem]], str]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class CleanupTracker:
    """Tracks authorized temporary changes for one engagement."""

    path: str
    engagement_id: str = ""
    on_event: Optional[Callable[[str, str], None]] = None
    guard: Optional[Callable[[], None]] = None
    lock_path: str = ""  # shared engagement-level coordination lock (falls back to own file)
    _items: List[CleanupItem] = field(default_factory=list, repr=False)
    _pending: List[Mutation] = field(default_factory=list, repr=False)

    def _lock(self) -> str:
        return self.lock_path or self.path

    def __post_init__(self) -> None:
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._load()

    # -- persistence ------------------------------------------------------
    def _read_file(self) -> List[CleanupItem]:
        text = read_text_retry(self.path)
        if text is None:
            return []
        out: List[CleanupItem] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                out.append(CleanupItem.from_dict(json.loads(line)))
            except (json.JSONDecodeError, KeyError) as exc:
                raise CleanupError(f"corrupt cleanup log: {exc}") from exc
        return out

    def _load(self) -> None:
        self._items = self._read_file()

    def _rewrite(self) -> Optional[str]:
        """Apply the queued mutation(s) to current on-disk items, under the lock."""
        affected: Optional[str] = None
        with file_lock(self._lock()):
            if self.guard is not None:
                self.guard()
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

    def _apply(self, fn: Mutation) -> CleanupItem:
        """Run exactly this one mutation; discard it if the write fails (no replay)."""
        self._pending = [fn]
        try:
            affected = self._rewrite()
        except BaseException:
            self._pending = []
            raise
        assert affected is not None
        return self._get(affected)

    def _emit(self, action: str, note: str) -> None:
        if self.on_event is not None:
            self.on_event(action, note)

    def reload(self) -> None:
        """Re-read the cleanup log from disk (drops no persisted state)."""
        self._load()

    # -- registration -----------------------------------------------------
    def register(
        self,
        description: str,
        *,
        owner: str = "",
        change_type: str = "other",
        target: str = "",
        mandatory: bool = True,
        verify_required: bool = False,
        note: Optional[str] = None,
    ) -> CleanupItem:
        """Register a temporary change that will need to be reversed."""
        self._load()  # reconcile with disk so a stale session can't drop others' items
        if not description:
            raise CleanupError("a cleanup item needs a description")
        if change_type not in CHANGE_TYPES:
            raise CleanupError(f"unknown change_type {change_type!r}; expected one of {CHANGE_TYPES}")
        item = CleanupItem(
            id=uuid.uuid4().hex,
            engagement_id=self.engagement_id,
            description=description,
            owner=owner,
            created_at=_now_iso(),
            change_type=change_type,
            target=target,
            mandatory=mandatory,
            verify_required=verify_required,
            note=note,
        )

        def fn(disk: Dict[str, CleanupItem]) -> str:
            disk[item.id] = item
            return item.id

        res = self._apply(fn)
        self._emit("cleanup_registered", f"{res.id} {res.change_type} {res.description}")
        return res

    # -- transitions ------------------------------------------------------
    def _get(self, item_id: str) -> CleanupItem:
        exact = [it for it in self._items if it.id == item_id]
        if exact:
            return exact[0]
        prefix = [it for it in self._items if it.id.startswith(item_id)]
        if len(prefix) == 1:
            return prefix[0]
        if len(prefix) > 1:
            raise CleanupError(f"ambiguous cleanup id prefix {item_id!r} ({len(prefix)} matches)")
        raise CleanupError(f"no such cleanup item: {item_id}")

    def restore(self, item_id: str, *, by: str = "", note: Optional[str] = None) -> CleanupItem:
        self._load()
        cid = self._get(item_id).id

        def fn(disk: Dict[str, CleanupItem]) -> str:
            base = disk.get(cid)
            if base is None:
                raise CleanupError(f"no such cleanup item: {cid}")
            # Re-check the waiver on the latest row: a waiver committed by another
            # session wins, and restore must not override it.
            if base.status == CleanupStatus.WAIVED.value:
                raise CleanupError(f"{cid} was waived; cannot mark restored")
            disk[cid] = replace(base, status=CleanupStatus.RESTORED.value, restored_at=_now_iso(),
                                restored_by=by, note=(note if note else base.note))
            return cid

        res = self._apply(fn)
        self._emit("cleanup_restored", f"{res.id} {res.description}")
        return res

    def verify(self, item_id: str, *, by: str = "") -> CleanupItem:
        self._load()
        cid = self._get(item_id).id

        def fn(disk: Dict[str, CleanupItem]) -> str:
            base = disk.get(cid)
            if base is None:
                raise CleanupError(f"no such cleanup item: {cid}")
            if base.status != CleanupStatus.RESTORED.value:
                raise CleanupError(f"{cid} must be restored before it can be verified (status={base.status})")
            disk[cid] = replace(base, status=CleanupStatus.VERIFIED.value,
                                verified_at=_now_iso(), verified_by=by)
            return cid

        res = self._apply(fn)
        self._emit("cleanup_verified", f"{res.id} {res.description}")
        return res

    def waive(self, item_id: str, *, reason: str, by: str = "") -> CleanupItem:
        """Explicitly accept a residual change (e.g. the client will keep it)."""
        if not reason:
            raise CleanupError("waiving a cleanup item requires a reason")
        self._load()
        cid = self._get(item_id).id

        def fn(disk: Dict[str, CleanupItem]) -> str:
            base = disk.get(cid)
            if base is None:
                raise CleanupError(f"no such cleanup item: {cid}")
            disk[cid] = replace(base, status=CleanupStatus.WAIVED.value,
                                waived_reason=reason, waived_by=by)
            return cid

        res = self._apply(fn)
        self._emit("cleanup_waived", f"{res.id} {res.description}: {reason}")
        return res

    def assign(self, item_id: str, assignee: str, *, by: str = "") -> CleanupItem:
        self._load()
        cid = self._get(item_id).id

        def fn(disk: Dict[str, CleanupItem]) -> str:
            base = disk.get(cid)
            if base is None:
                raise CleanupError(f"no such cleanup item: {cid}")
            disk[cid] = replace(base, assignee=assignee)
            return cid

        res = self._apply(fn)
        self._emit("cleanup_assigned", f"{res.id} -> {assignee or 'unassigned'}")
        return res

    # -- queries ----------------------------------------------------------
    def get(self, item_id: str) -> CleanupItem:
        return self._get(item_id)

    def list(self, *, status: Optional[str] = None) -> List[CleanupItem]:
        if status is None:
            return list(self._items)
        return [it for it in self._items if it.status == status]

    def outstanding(self) -> List[CleanupItem]:
        """Mandatory items that still block closure."""
        return [it for it in self._items if it.is_outstanding()]

    def closure_blocked(self) -> bool:
        return bool(self.outstanding())

    def __len__(self) -> int:
        return len(self._items)

    # -- summary ----------------------------------------------------------
    def summary(self) -> Dict[str, Any]:
        items = self._items
        pending = sum(1 for i in items if i.status == CleanupStatus.PENDING.value)
        restored = sum(1 for i in items if i.status == CleanupStatus.RESTORED.value)
        verified = sum(1 for i in items if i.status == CleanupStatus.VERIFIED.value)
        waived = sum(1 for i in items if i.status == CleanupStatus.WAIVED.value)
        needs_verify = sum(1 for i in items if i.requires_verification())
        blockers = self.outstanding()
        return {
            "registered": len(items),
            "pending": pending,
            "restored": restored,
            "verified": verified,
            "waived": waived,
            "requires_verification": needs_verify,
            "outstanding_mandatory": len(blockers),
            "closure": "BLOCKED" if blockers else "CLEAR",
        }

    def format_summary(self) -> str:
        s = self.summary()
        return (
            "ENGAGEMENT CLEANUP SUMMARY\n\n"
            f"Registered changes      {s['registered']:3}\n"
            f"Restored                {s['restored']:3}\n"
            f"Verified                {s['verified']:3}\n"
            f"Waived                  {s['waived']:3}\n"
            f"Pending                 {s['pending']:3}\n"
            f"Requires verification   {s['requires_verification']:3}\n\n"
            f"Engagement closure      {s['closure']}"
        )
