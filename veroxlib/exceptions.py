"""Typed exception hierarchy for verox.

Every error verox raises derives from :class:`VeroxError`.
"""

from __future__ import annotations


class VeroxError(Exception):
    """Base class for every error raised by verox."""


class KnowledgeError(VeroxError):
    """The knowledge pack is missing, invalid, or references unknown ids."""


class UnknownTechnique(VeroxError, KeyError):
    """A requested ATT&CK technique id is not in the knowledge pack."""


class ClassificationError(VeroxError):
    """A planned action could not be classified into a technique."""


class RulesetError(VeroxError):
    """A detection ruleset could not be loaded."""


class ScopeError(VeroxError):
    """An action targeted something outside the authorized engagement scope."""


class DependencyError(VeroxError, RuntimeError):
    """A required optional dependency (extra) is missing."""


__all__ = [
    "VeroxError",
    "KnowledgeError",
    "UnknownTechnique",
    "ClassificationError",
    "RulesetError",
    "ScopeError",
    "DependencyError",
]
