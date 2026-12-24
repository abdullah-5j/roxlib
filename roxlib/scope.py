"""Engagement scope guard (shared Roxlib safety primitive).

Build a scope from hostnames, wildcard domains (``*.example.com``), IPs and CIDRs;
``allows``/``check`` answer whether a target is in scope. An empty scope is
permissive. Foresight is offline and does not make network calls, so this is
provided for the wider Roxlib suite (recon/web modules, roadmap) and for callers
that want to assert scope around their own actions.
"""

from __future__ import annotations

import contextlib
import contextvars
import ipaddress
import urllib.parse
from dataclasses import dataclass, field
from typing import Iterable, Iterator, List, Optional

from .exceptions import ScopeError


def _host_of(target: str) -> str:
    t = (target or "").strip()
    if not t:
        return ""
    if "://" in t:
        return (urllib.parse.urlsplit(t).hostname or "").lower()
    if t.startswith("[") and "]" in t:
        return t[1 : t.index("]")].lower()
    if t.count(":") == 1:
        return t.split(":", 1)[0].lower()
    return t.lower()


@dataclass
class Scope:
    hosts: set = field(default_factory=set)
    wildcards: List[str] = field(default_factory=list)
    networks: list = field(default_factory=list)

    @classmethod
    def from_entries(cls, entries: Iterable[str]) -> "Scope":
        scope = cls()
        for raw in entries:
            scope.add(raw)
        return scope

    def add(self, entry: str) -> "Scope":
        e = (entry or "").strip().lower()
        if not e:
            return self
        try:
            self.networks.append(ipaddress.ip_network(e, strict=False))
            return self
        except ValueError:
            pass
        if e.startswith("*."):
            self.wildcards.append(e[1:])
            return self
        host = _host_of(e)
        if host:
            self.hosts.add(host)
        return self

    def is_empty(self) -> bool:
        return not (self.hosts or self.wildcards or self.networks)

    def allows(self, target: str) -> bool:
        if self.is_empty():
            return True
        host = _host_of(target)
        if not host:
            return False
        if host in self.hosts:
            return True
        for suffix in self.wildcards:
            if host.endswith(suffix) or host == suffix.lstrip("."):
                return True
        if self.networks:
            try:
                ip = ipaddress.ip_address(host)
            except ValueError:
                ip = None
            if ip is not None and any(ip in net for net in self.networks):
                return True
        return False

    def check(self, target: str) -> None:
        if not self.allows(target):
            raise ScopeError(f"Target {target!r} is outside the authorized scope.")


_active: contextvars.ContextVar[Optional[Scope]] = contextvars.ContextVar("verox_active_scope", default=None)


def set_active(scope: Optional[Scope]) -> None:
    _active.set(scope)


def get_active() -> Optional[Scope]:
    return _active.get()


@contextlib.contextmanager
def use_scope(scope: "Scope | Iterable[str] | None") -> Iterator[Optional[Scope]]:
    if scope is not None and not isinstance(scope, Scope):
        scope = Scope.from_entries(scope)
    token = _active.set(scope)
    try:
        yield scope
    finally:
        _active.reset(token)


__all__ = ["Scope", "set_active", "get_active", "use_scope"]
