"""Classify a planned action into ATT&CK technique(s).

Two entry points:
- an explicit technique id ("T1003.001"), validated against the pack;
- a *modeled* command — matched against curated behavior signatures (known tool
  names, hive paths, API/command shapes), NOT raw attacker-controlled substrings.
  Changing a cosmetic flag does not defeat a behavior signature, and an action we
  cannot recognise returns no technique (an honest "unknown") rather than a guess.
"""

from __future__ import annotations

import re
from typing import List

from .knowledge import Knowledge

_TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$", re.IGNORECASE)


def looks_like_technique(text: str) -> bool:
    return bool(_TECHNIQUE_RE.fullmatch((text or "").strip()))


def _pattern_matches(pattern: dict, haystack: str) -> bool:
    if "all" in pattern:
        return all(tok.lower() in haystack for tok in pattern["all"])
    if "any" in pattern:
        return any(tok.lower() in haystack for tok in pattern["any"])
    if "regex" in pattern:
        try:
            return re.search(pattern["regex"], haystack, re.IGNORECASE) is not None
        except re.error:
            return False
    return False


def classify_command(command: str, knowledge: Knowledge) -> List[str]:
    """Return the technique ids whose behavior signatures match ``command``."""
    haystack = " ".join((command or "").lower().split())
    hits: List[str] = []
    for tid in knowledge.all_technique_ids():
        for pattern in knowledge.command_patterns(tid):
            if _pattern_matches(pattern, haystack):
                hits.append(tid)
                break
    return hits


__all__ = ["looks_like_technique", "classify_command"]
