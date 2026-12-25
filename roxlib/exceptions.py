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


class LedgerDurabilityError(LedgerError):
    """A ledger record was written and flushed, but ``fsync`` did not confirm it
    reached stable storage.

    Write and flush returned, so the row may be visible on reopen, but its
    survival across an OS crash, power loss, or device error is **unconfirmed**
    (``synced`` is ``False``). A successful :meth:`~roxlib.ledger.OperationLedger.verify`
    only confirms that the *readable* on-disk contents form an intact chain — it
    is not proof of durability. The caller should **not** re-append (that would
    duplicate the row); reopen the ledger and reconcile instead. The attempted
    record is available as :attr:`record` and the underlying OS error as
    ``__cause__``. The message never embeds raw record contents, so it is safe
    to log.
    """

    def __init__(self, record: object, message: str | None = None) -> None:
        self.record = record
        self.synced = False
        super().__init__(
            message
            or "ledger record was written and flushed, but fsync did not confirm "
            "durability (sync unconfirmed); the row may be present but is not "
            "guaranteed after a crash or device error. Reopen and reconcile "
            "(verify) before retrying; do not re-append."
        )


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
    "LedgerDurabilityError",
    "EvidenceError",
    "CleanupError",
    "FindingError",
    "LockError",
    "DependencyError",
]
