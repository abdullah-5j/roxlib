"""Retention helpers: compute a retain-until stamp and test expiry.

roxlib never auto-deletes evidence; these helpers only let an operator *find*
items past their retention window and decide what to do.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def retain_until(days: int, *, start: Optional[datetime] = None) -> str:
    """ISO stamp ``days`` after ``start`` (default now, UTC)."""
    base = _as_utc(start) if start else datetime.now(timezone.utc)
    return (base + timedelta(days=days)).isoformat()


def is_expired(retain_until_iso: Optional[str], *, at: Optional[datetime] = None) -> bool:
    """True when ``at`` (default now) is past the retain-until stamp.

    Evidence with no retention set never expires.
    """
    if not retain_until_iso:
        return False
    now = _as_utc(at) if at else datetime.now(timezone.utc)
    try:
        due = datetime.fromisoformat(retain_until_iso)
    except ValueError:
        return False
    return now > _as_utc(due)
