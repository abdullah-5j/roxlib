"""Explainable detectability scoring.

The score is a 0-100 *relative loudness* estimate, not a probability. Every point
is attributed to a specific rule or indicator (see ``score_breakdown``), so the
number can always be explained and argued with. Matched rules contribute by
severity with diminishing returns (so a pile of low rules can't dominate), plus a
bonus for the single loudest inherent indicator (so an action that is loud by
nature — e.g. clearing the event log — still scores even with sparse rules).
"""

from __future__ import annotations

from typing import List, Tuple

from .model import Indicator, RuleMatch, ScoreContribution

_LEVEL_POINTS = {"critical": 40, "high": 25, "medium": 12, "low": 5, "info": 0}
_INDICATOR_BONUS = {"critical": 20, "high": 10, "medium": 5, "low": 2, "info": 0}
_DECAYS = [1.0, 0.7, 0.5, 0.35, 0.25]
_LOUDNESS_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _level_for(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 55:
        return "high"
    if score >= 30:
        return "medium"
    if score >= 12:
        return "low"
    return "info"


def score_forecast(matched_rules: List[RuleMatch], indicators: List[Indicator]) -> Tuple[int, str, List[ScoreContribution]]:
    # De-duplicate rules by id, strongest level kept.
    by_id: dict = {}
    for r in matched_rules:
        prev = by_id.get(r.id)
        if prev is None or _LEVEL_POINTS.get(r.level, 0) > _LEVEL_POINTS.get(prev.level, 0):
            by_id[r.id] = r
    rules = sorted(by_id.values(), key=lambda r: _LEVEL_POINTS.get(r.level, 0), reverse=True)

    contributions: List[ScoreContribution] = []
    total = 0
    for i, r in enumerate(rules):
        base = _LEVEL_POINTS.get(r.level, 0)
        factor = _DECAYS[i] if i < len(_DECAYS) else 0.2
        pts = round(base * factor)
        if pts > 0:
            contributions.append(ScoreContribution(source=r.id, points=pts, reason=f"{r.level} rule: {r.title}"))
            total += pts

    if indicators:
        loudest = min(indicators, key=lambda ind: _LOUDNESS_ORDER.get(ind.loudness, 99))
        bonus = _INDICATOR_BONUS.get(loudest.loudness, 0)
        if bonus > 0:
            contributions.append(
                ScoreContribution(source=loudest.id, points=bonus, reason=f"{loudest.loudness} inherent indicator: {loudest.description}")
            )
            total += bonus

    total = max(0, min(100, total))
    return total, _level_for(total), contributions


__all__ = ["score_forecast"]
