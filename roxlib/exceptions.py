"""Typed exception hierarchy for roxlib.

Every error roxlib raises derives from :class:`RoxError`, so callers can catch
everything with one ``except RoxError`` and react precisely to subclasses.
"""

from __future__ import annotations


class RoxError(Exception):
    """Base class for every error raised by roxlib."""


class KnowledgeError(RoxError):
    """The knowledge pack is missing, invalid, or references unknown ids."""


class UnknownTechnique(RoxError, KeyError):
    """A requested ATT&CK technique id is not in the knowledge pack."""


class ClassificationError(RoxError):
    """A planned action could not be classified into a technique."""


class RulesetError(RoxError):
    """A detection ruleset could not be loaded."""


class ScopeError(RoxError):
    """An action targeted something outside the authorized engagement scope."""


class AuthorizationError(RoxError, ValueError):
    """Invalid, contradictory, or unsafe engagement authorization configuration."""


class EngagementError(RoxError):
    """An engagement could not be created, loaded, or is in an invalid state."""


class LedgerError(RoxError):
    """A ledger could not be read, or is in an unexpected/unsupported state."""


class EvidenceError(RoxError):
    """Evidence could not be added, read, verified, or exported."""


class CleanupError(RoxError):
    """A cleanup item could not be registered or transitioned, or closure is blocked."""


class FindingError(RoxError):
    """A finding could not be created, transitioned, or retested."""


class LockError(RoxError):
    """A storage lock could not be acquired; the write was refused (fail-closed)."""


class DependencyError(RoxError, RuntimeError):
    """A required optional dependency (extra) is missing."""


__all__ = [
    "RoxError",
    "KnowledgeError",
    "UnknownTechnique",
    "ClassificationError",
    "RulesetError",
    "ScopeError",
    "AuthorizationError",
    "EngagementError",
    "LedgerError",
    "EvidenceError",
    "CleanupError",
    "FindingError",
    "LockError",
    "DependencyError",
]
