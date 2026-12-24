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
from typing import Any, Callable, Dict, List, Optional, Tuple

from .._locking import file_lock, read_text_retry, replace_retry
from ..exceptions import CleanupError
from .models import CHANGE_TYPES, CleanupItem, CleanupStatus

Mutation = Tuple[str, Callable[[Optional[CleanupItem]], CleanupItem]]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class CleanupTracker:
    """Tracks authorized temporary changes for one engagement."""

    path: str
    engagement_id: str = ""
    on_event: Optional[Callable[[str, str], None]] = None
    guard: Optional[Callable[[], None]] = None
    _items: List[CleanupItem] = field(default_factory=list, repr=False)
    _pending: List[Mutation] = field(default_factory=list, repr=False)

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

    def _rewrite(self) -> None:
        """Apply queued mutations to the current on-disk items, under the lock, so
        a writer changes only its own item/fields and never rolls back a concurrent
        edit; an optional guard rejects a stale engagement handle before writing."""
        with file_lock(self.path):
            if self.guard is not None:
                self.guard()
            disk = {it.id: it for it in self._read_file()}
            for cid, fn in self._pending:
                disk[cid] = fn(disk.get(cid))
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

    def _apply(self, item_id: str, fn: Callable[[Optional[CleanupItem]], CleanupItem]) -> CleanupItem:
        self._pending.append((item_id, fn))
        self._rewrite()
        return self._get(item_id)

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
        res = self._apply(item.id, lambda cur: item)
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
        it = self._get(item_id)
        if it.status == CleanupStatus.WAIVED.value:
            raise CleanupError(f"{item_id} was waived; cannot mark restored")

        def fn(cur: Optional[CleanupItem]) -> CleanupItem:
            base = cur if cur is not None else it
            return replace(base, status=CleanupStatus.RESTORED.value, restored_at=_now_iso(),
                           restored_by=by, note=(note if note else base.note))

        res = self._apply(it.id, fn)
        self._emit("cleanup_restored", f"{res.id} {res.description}")
        return res

    def verify(self, item_id: str, *, by: str = "") -> CleanupItem:
        self._load()
        it = self._get(item_id)
        if it.status != CleanupStatus.RESTORED.value:
            raise CleanupError(f"{item_id} must be restored before it can be verified (status={it.status})")
        res = self._apply(it.id, lambda cur: replace(
            cur if cur is not None else it, status=CleanupStatus.VERIFIED.value,
            verified_at=_now_iso(), verified_by=by))
        self._emit("cleanup_verified", f"{res.id} {res.description}")
        return res

    def waive(self, item_id: str, *, reason: str, by: str = "") -> CleanupItem:
        """Explicitly accept a residual change (e.g. the client will keep it)."""
        if not reason:
            raise CleanupError("waiving a cleanup item requires a reason")
        self._load()
        it = self._get(item_id)
        res = self._apply(it.id, lambda cur: replace(
            cur if cur is not None else it, status=CleanupStatus.WAIVED.value,
            waived_reason=reason, waived_by=by))
        self._emit("cleanup_waived", f"{res.id} {res.description}: {reason}")
        return res

    def assign(self, item_id: str, assignee: str, *, by: str = "") -> CleanupItem:
        self._load()
        it = self._get(item_id)
        res = self._apply(it.id, lambda cur: replace(cur if cur is not None else it, assignee=assignee))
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
