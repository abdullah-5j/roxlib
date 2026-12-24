"""Engagement authorization — the hardened scope for a red-team operation.

An :class:`Authorization` wraps the low-level :class:`veroxlib.scope.Scope` with
the things a real authorized engagement needs:

- **assets** in scope and **exclusions** that override them (an excluded host is
  never in scope, even if an asset rule would allow it);
- an **engagement window** (``starts_at`` / ``expires_at``) so testing outside the
  authorized dates fails;
- optional **testing windows** (e.g. ``"Mon-Fri 18:00-06:00"``) so activity only
  passes during approved hours;
- an **emergency stop** (kill switch) that denies everything until resumed;
- a reference to the **authorization document** and an append-only **change
  history**, so every scope change is accountable.

``check(target)`` raises :class:`ScopeError` with a precise reason; this is the
guard a red-team operator keeps between their tooling and the target.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, time, timezone
from typing import Any, Dict, List, Optional

from .exceptions import ScopeError
from .scope import Scope

_DAYS = {"mon": 0, "tue": 1, "wed": 2, "thu": 3, "fri": 4, "sat": 5, "sun": 6}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_dt(value: Any) -> Optional[datetime]:
    if value is None or isinstance(value, datetime):
        return value
    try:
        dt = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


@dataclass
class ScopeChange:
    ts: str
    actor: str
    action: str
    detail: str

    def to_dict(self) -> Dict[str, Any]:
        return {"ts": self.ts, "actor": self.actor, "action": self.action, "detail": self.detail}


@dataclass
class TestingWindow:
    """An approved time window like ``Mon-Fri 18:00-06:00`` (overnight supported)."""

    __test__ = False  # not a pytest test class despite the 'Test...' name

    days: List[int]
    start: time
    end: time

    def contains(self, dt: datetime) -> bool:
        if dt.weekday() not in self.days:
            # Overnight windows also cover the early hours of the *next* day.
            if self.end <= self.start and ((dt.weekday() - 1) % 7) in self.days and dt.time() < self.end:
                return True
            return False
        t = dt.time()
        if self.end <= self.start:  # wraps past midnight
            return t >= self.start or t < self.end
        return self.start <= t < self.end

    @classmethod
    def parse(cls, spec: str) -> Optional["TestingWindow"]:
        try:
            parts = spec.strip().split()
            if len(parts) != 2:
                return None
            day_spec, time_spec = parts
            days = cls._parse_days(day_spec)
            s, e = time_spec.split("-")
            return cls(days=days, start=cls._parse_time(s), end=cls._parse_time(e)) if days else None
        except (ValueError, KeyError):
            return None

    @staticmethod
    def _parse_days(spec: str) -> List[int]:
        spec = spec.lower()
        if spec in ("*", "all", "daily"):
            return list(range(7))
        if "-" in spec:
            a, b = spec.split("-")
            ia, ib = _DAYS[a[:3]], _DAYS[b[:3]]
            return [d % 7 for d in range(ia, ib + 1)] if ia <= ib else [d % 7 for d in range(ia, ib + 8)]
        return [_DAYS[spec[:3]]]

    @staticmethod
    def _parse_time(spec: str) -> time:
        spec = spec.strip()
        if spec in ("24:00", "2400"):
            return time(23, 59, 59)
        h, m = spec.split(":")
        return time(int(h), int(m))


@dataclass
class Authorization:
    assets: Scope = field(default_factory=Scope)
    exclusions: Scope = field(default_factory=Scope)
    starts_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    windows: List[TestingWindow] = field(default_factory=list)
    authorization_ref: Optional[str] = None
    emergency_stopped: bool = False
    history: List[ScopeChange] = field(default_factory=list)
    strict: bool = False

    # ---- construction ----
    @classmethod
    def create(
        cls,
        *,
        assets: Optional[List[str]] = None,
        exclusions: Optional[List[str]] = None,
        starts: Any = None,
        expires: Any = None,
        windows: Optional[List[str]] = None,
        authorization_ref: Optional[str] = None,
        strict: bool = False,
    ) -> "Authorization":
        auth = cls(
            assets=Scope.from_entries(assets or []),
            exclusions=Scope.from_entries(exclusions or []),
            starts_at=_parse_dt(starts),
            expires_at=_parse_dt(expires),
            windows=[w for w in (TestingWindow.parse(s) for s in (windows or [])) if w is not None],
            authorization_ref=authorization_ref,
            strict=strict,
        )
        return auth

    # ---- state ----
    def is_active(self, at: Optional[datetime] = None) -> bool:
        at = at or _now()
        if self.emergency_stopped:
            return False
        if self.starts_at and at < self.starts_at:
            return False
        if self.expires_at and at > self.expires_at:
            return False
        return True

    def in_window(self, at: Optional[datetime] = None) -> bool:
        if not self.windows:
            return True
        at = at or _now()
        return any(w.contains(at) for w in self.windows)

    def allows(self, target: str, *, at: Optional[datetime] = None) -> bool:
        if self.emergency_stopped or not self.is_active(at) or not self.in_window(at):
            return False
        if not self.exclusions.is_empty() and self.exclusions.allows(target):
            return False  # explicit exclusion wins
        return self.assets.allows(target)

    def reason(self, target: str, *, at: Optional[datetime] = None) -> Optional[str]:
        """Return why ``target`` is denied, or None if allowed."""
        at = at or _now()
        if self.emergency_stopped:
            return "emergency stop is active"
        if self.starts_at and at < self.starts_at:
            return f"engagement has not started (starts {self.starts_at.isoformat()})"
        if self.expires_at and at > self.expires_at:
            return f"engagement authorization expired ({self.expires_at.isoformat()})"
        if not self.in_window(at):
            return "outside the approved testing window"
        if not self.exclusions.is_empty() and self.exclusions.allows(target):
            return f"{target!r} is explicitly excluded from scope"
        if not self.assets.allows(target):
            return f"{target!r} is not in the authorized asset scope"
        return None

    def check(self, target: str, *, at: Optional[datetime] = None) -> None:
        why = self.reason(target, at=at)
        if why is not None:
            raise ScopeError(f"Blocked: {why}")

    # ---- mutation (accountable) ----
    def _log(self, actor: str, action: str, detail: str) -> None:
        self.history.append(ScopeChange(ts=_now().isoformat(), actor=actor, action=action, detail=detail))

    def add_asset(self, entry: str, *, actor: str = "unknown") -> "Authorization":
        self.assets.add(entry)
        self._log(actor, "add_asset", entry)
        return self

    def add_exclusion(self, entry: str, *, actor: str = "unknown") -> "Authorization":
        self.exclusions.add(entry)
        self._log(actor, "add_exclusion", entry)
        return self

    def emergency_stop(self, *, reason: str = "", actor: str = "unknown") -> "Authorization":
        self.emergency_stopped = True
        self._log(actor, "emergency_stop", reason)
        return self

    def resume(self, *, actor: str = "unknown") -> "Authorization":
        self.emergency_stopped = False
        self._log(actor, "resume", "")
        return self

    # ---- serialization ----
    def to_dict(self) -> Dict[str, Any]:
        return {
            "assets": sorted(self.assets.hosts) + [f"*{w}" for w in self.assets.wildcards] + [str(n) for n in self.assets.networks],
            "exclusions": sorted(self.exclusions.hosts) + [f"*{w}" for w in self.exclusions.wildcards] + [str(n) for n in self.exclusions.networks],
            "starts_at": self.starts_at.isoformat() if self.starts_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "authorization_ref": self.authorization_ref,
            "emergency_stopped": self.emergency_stopped,
            "windows": [f"{w.days} {w.start.isoformat()}-{w.end.isoformat()}" for w in self.windows],
            "strict": self.strict,
            "history": [h.to_dict() for h in self.history],
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Authorization":
        auth = cls.create(
            assets=d.get("assets"),
            exclusions=d.get("exclusions"),
            starts=d.get("starts_at"),
            expires=d.get("expires_at"),
            authorization_ref=d.get("authorization_ref"),
            strict=bool(d.get("strict", False)),
        )
        auth.emergency_stopped = bool(d.get("emergency_stopped", False))
        for h in d.get("history", []):
            if isinstance(h, dict):
                auth.history.append(ScopeChange(ts=h.get("ts", ""), actor=h.get("actor", ""), action=h.get("action", ""), detail=h.get("detail", "")))
        return auth


__all__ = ["Authorization", "TestingWindow", "ScopeChange"]
