"""Engagement authorization — the hardened scope for a red-team operation.

An :class:`Authorization` wraps the low-level :class:`roxlib.scope.Scope` with the
things a real authorized engagement needs:

- **assets** in scope and **exclusions** that override them (an excluded host is
  never in scope, even if an asset rule would allow it);
- an **engagement window** (``starts_at`` / ``expires_at``) so testing outside the
  authorized dates fails;
- optional **testing windows** (e.g. ``"Mon-Fri 18:00-06:00"``) so activity only
  passes during approved hours;
- an **emergency stop** (kill switch) that denies everything until resumed, with
  the responsible operator, reason and timestamp recorded;
- a reference to the **authorization document** and an append-only **change
  history**, so every scope change is accountable.

Serialization is **lossless and versioned**: every field round-trips through
``to_dict`` / ``from_dict`` (testing windows are stored structurally), and
``strict`` mode rejects malformed or unsafe configurations with a typed
:class:`roxlib.exceptions.AuthorizationError` instead of silently becoming
permissive.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, time, timezone
from typing import Any, Dict, List, Optional

from ._logging import get_logger
from .exceptions import AuthorizationError, ScopeError
from .scope import Scope

logger = get_logger()

SCHEMA_VERSION = 1
_DAYS = {"mon": 0, "tue": 1, "wed": 2, "thu": 3, "fri": 4, "sat": 5, "sun": 6}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_dt(value: Any) -> Optional[datetime]:
    if value is None or isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if isinstance(value, datetime) and value.tzinfo is None else value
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
        t = dt.time()
        wd = dt.weekday()
        if self.end <= self.start:  # overnight window (e.g. 18:00-06:00)
            # The evening portion [start, 24:00) starts on an approved day.
            if wd in self.days and t >= self.start:
                return True
            # The early-morning portion [00:00, end) belongs to the *previous*
            # day's session, so it is only valid if that previous day is approved.
            # (Monday 03:00 is NOT in "Mon-Fri 18:00-06:00": its session would have
            # started Sunday evening, which is not approved.)
            if ((wd - 1) % 7) in self.days and t < self.end:
                return True
            return False
        # Same-day window.
        return wd in self.days and self.start <= t < self.end

    def to_dict(self) -> Dict[str, Any]:
        return {"days": list(self.days), "start": self.start.isoformat(), "end": self.end.isoformat()}

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> Optional["TestingWindow"]:
        try:
            return cls(
                days=[int(x) for x in d["days"]],
                start=time.fromisoformat(str(d["start"])),
                end=time.fromisoformat(str(d["end"])),
            )
        except (KeyError, ValueError, TypeError):
            return None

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

    @classmethod
    def _parse_legacy(cls, spec: str) -> Optional["TestingWindow"]:
        """Migrate the old serialized form ``"[0, 1, 2, 3, 4] 18:00:00-06:00:00"``
        (a weekday list and times with seconds)."""
        spec = spec.strip()
        if not spec.startswith("["):
            return None
        try:
            rb = spec.index("]")
            days = [int(x) % 7 for x in spec[1:rb].split(",") if x.strip()]
            s, e = spec[rb + 1:].strip().split("-")
            return cls(days=days, start=cls._parse_time(s), end=cls._parse_time(e)) if days else None
        except (ValueError, KeyError):
            return None

    @classmethod
    def coerce(cls, spec: str) -> Optional["TestingWindow"]:
        """Parse the canonical form, falling back to the legacy serialized form."""
        return cls.parse(spec) or cls._parse_legacy(spec)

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
        if spec in ("24:00", "2400", "24:00:00"):
            return time(23, 59, 59)
        parts = spec.split(":")
        h = int(parts[0])
        m = int(parts[1]) if len(parts) > 1 else 0
        s = int(parts[2]) if len(parts) > 2 else 0
        return time(h, m, s)


@dataclass
class Authorization:
    assets: Scope = field(default_factory=Scope)
    exclusions: Scope = field(default_factory=Scope)
    starts_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    windows: List[TestingWindow] = field(default_factory=list)
    authorization_ref: Optional[str] = None
    emergency_stopped: bool = False
    stopped_at: Optional[str] = None
    stopped_by: Optional[str] = None
    stop_reason: Optional[str] = None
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
        issues: List[str] = []
        starts_at = _parse_dt_checked(starts, "starts", issues)
        expires_at = _parse_dt_checked(expires, "expires", issues)

        parsed_windows: List[TestingWindow] = []
        for spec in windows or []:
            w = TestingWindow.parse(spec)
            if w is None:
                issues.append(f"malformed testing window: {spec!r}")
            else:
                parsed_windows.append(w)

        for label, entries in (("asset", assets or []), ("exclusion", exclusions or [])):
            for e in entries:
                if not str(e).strip() or any(c.isspace() for c in str(e).strip()):
                    issues.append(f"malformed {label} entry: {e!r}")

        auth = cls(
            assets=Scope.from_entries(assets or []),
            exclusions=Scope.from_entries(exclusions or []),
            starts_at=starts_at,
            expires_at=expires_at,
            windows=parsed_windows,
            authorization_ref=authorization_ref,
            strict=strict,
        )
        auth._validate(issues)
        return auth

    def _validate(self, issues: Optional[List[str]] = None) -> None:
        issues = list(issues or [])
        if self.starts_at and self.expires_at and self.starts_at > self.expires_at:
            issues.append("engagement start date is after its expiry date")
        if self.strict and self.assets.is_empty():
            issues.append("strict mode requires at least one authorized asset")
        if issues:
            if self.strict:
                raise AuthorizationError("invalid authorization: " + "; ".join(issues))
            for msg in issues:
                logger.warning("authorization: %s", msg)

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
        return self.reason(target, at=at) is None

    def reason(self, target: str, *, at: Optional[datetime] = None) -> Optional[str]:
        """Return why ``target`` is denied right now, or None if allowed."""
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
        self.stopped_at = _now().isoformat()
        self.stopped_by = actor
        self.stop_reason = reason
        self._log(actor, "emergency_stop", reason)
        return self

    def resume(self, *, actor: str = "unknown") -> "Authorization":
        self.emergency_stopped = False
        self.stopped_at = None
        self.stopped_by = None
        self.stop_reason = None
        self._log(actor, "resume", "")
        return self

    # ---- serialization (lossless + versioned) ----
    @staticmethod
    def _scope_entries(scope: Scope) -> List[str]:
        return sorted(scope.hosts) + [f"*{w}" for w in scope.wildcards] + [str(n) for n in scope.networks]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "assets": self._scope_entries(self.assets),
            "exclusions": self._scope_entries(self.exclusions),
            "starts_at": self.starts_at.isoformat() if self.starts_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "authorization_ref": self.authorization_ref,
            "strict": self.strict,
            "emergency_stopped": self.emergency_stopped,
            "stopped_at": self.stopped_at,
            "stopped_by": self.stopped_by,
            "stop_reason": self.stop_reason,
            "windows": [w.to_dict() for w in self.windows],
            "history": [h.to_dict() for h in self.history],
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Authorization":
        version = int(d.get("schema_version", 0))
        if version > SCHEMA_VERSION:
            raise AuthorizationError(
                f"authorization manifest schema v{version} is newer than supported (v{SCHEMA_VERSION}); upgrade roxlib"
            )
        # Detect invalid timestamps rather than silently dropping them (a dropped
        # expiry would make a policy *more* permissive).
        issues: List[str] = []
        starts_raw, expires_raw = d.get("starts_at"), d.get("expires_at")
        starts_at, expires_at = _parse_dt(starts_raw), _parse_dt(expires_raw)
        if starts_raw is not None and starts_at is None:
            issues.append(f"invalid starts_at timestamp: {starts_raw!r}")
        if expires_raw is not None and expires_at is None:
            issues.append(f"invalid expires_at timestamp: {expires_raw!r}")
        auth = cls(
            assets=Scope.from_entries(d.get("assets") or []),
            exclusions=Scope.from_entries(d.get("exclusions") or []),
            starts_at=starts_at,
            expires_at=expires_at,
            authorization_ref=d.get("authorization_ref"),
            strict=bool(d.get("strict", False)),
        )
        auth.emergency_stopped = bool(d.get("emergency_stopped", False))
        auth.stopped_at = d.get("stopped_at")
        auth.stopped_by = d.get("stopped_by")
        auth.stop_reason = d.get("stop_reason")
        for w in d.get("windows", []):
            tw = TestingWindow.from_dict(w) if isinstance(w, dict) else TestingWindow.coerce(str(w))
            if tw is None:
                # Never silently drop an authorization restriction we cannot read.
                raise AuthorizationError(f"cannot migrate testing window: {w!r}")
            auth.windows.append(tw)
        for h in d.get("history", []):
            if isinstance(h, dict):
                auth.history.append(ScopeChange(ts=h.get("ts", ""), actor=h.get("actor", ""), action=h.get("action", ""), detail=h.get("detail", "")))
        # Enforce strict validation on reload, not only at create() time.
        auth._validate(issues)
        return auth


def _parse_dt_checked(value: Any, label: str, issues: List[str]) -> Optional[datetime]:
    if value is None:
        return None
    dt = _parse_dt(value)
    if dt is None:
        issues.append(f"invalid {label} timestamp: {value!r}")
    return dt


__all__ = ["Authorization", "TestingWindow", "ScopeChange", "SCHEMA_VERSION"]
