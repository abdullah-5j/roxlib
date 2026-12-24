"""Collect quieter alternatives for a set of techniques (deduplicated)."""

from __future__ import annotations

from typing import List

from .knowledge import Knowledge
from .model import Alternative


def alternatives_for(technique_ids: List[str], knowledge: Knowledge) -> List[Alternative]:
    out: List[Alternative] = []
    seen: set = set()
    for tid in technique_ids:
        for a in knowledge.alternatives_for(tid):
            key = (a.objective, a.option)
            if key not in seen:
                seen.add(key)
                out.append(a)
    return out


__all__ = ["alternatives_for"]
