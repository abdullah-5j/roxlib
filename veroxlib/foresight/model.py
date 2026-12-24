"""Typed result objects for Foresight. Everything serialises to plain dicts."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

# Severity / loudness vocabulary used throughout.
LEVELS = ("critical", "high", "medium", "low", "info")


@dataclass(frozen=True)
class TechniqueRef:
    id: str
    name: str
    tactic: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TelemetryEvent:
    sensor: str                 # "sysmon" | "windows_security" | "auditd" | "sysmon_linux" ...
    event_id: "int | str"       # Sysmon/Security numeric id, or an auditd record type
    data_component: str         # e.g. "process_access"
    description: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Indicator:
    id: str
    description: str
    loudness: str        # one of LEVELS
    data_component: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RuleMatch:
    id: str
    title: str
    level: str           # critical|high|medium|low
    source: str          # "verox-seed" | "sigmahq" | user ruleset name
    technique: str
    why: str             # explainable reason this rule applies

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Alternative:
    objective: str
    option: str
    rationale: str
    expected_delta: int  # approximate change to the detectability score (negative = quieter)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ScoreContribution:
    source: str          # rule id or indicator id
    points: int
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Forecast:
    action: str
    techniques: List[TechniqueRef] = field(default_factory=list)
    telemetry: List[TelemetryEvent] = field(default_factory=list)
    indicators: List[Indicator] = field(default_factory=list)
    matched_rules: List[RuleMatch] = field(default_factory=list)
    alternatives: List[Alternative] = field(default_factory=list)
    score: int = 0
    level: str = "info"
    score_breakdown: List[ScoreContribution] = field(default_factory=list)
    ruleset: str = "verox-seed"
    platform: str = "windows"
    unknown: bool = False
    notes: List[str] = field(default_factory=list)

    @property
    def loudest_indicator(self) -> Optional[Indicator]:
        order = {lvl: i for i, lvl in enumerate(LEVELS)}
        return min(self.indicators, key=lambda i: order.get(i.loudness, 99), default=None)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action": self.action,
            "score": self.score,
            "level": self.level,
            "platform": self.platform,
            "ruleset": self.ruleset,
            "unknown": self.unknown,
            "techniques": [t.to_dict() for t in self.techniques],
            "telemetry": [t.to_dict() for t in self.telemetry],
            "indicators": [i.to_dict() for i in self.indicators],
            "matched_rules": [r.to_dict() for r in self.matched_rules],
            "alternatives": [a.to_dict() for a in self.alternatives],
            "score_breakdown": [c.to_dict() for c in self.score_breakdown],
            "notes": list(self.notes),
        }


__all__ = [
    "LEVELS",
    "TechniqueRef",
    "TelemetryEvent",
    "Indicator",
    "RuleMatch",
    "Alternative",
    "ScoreContribution",
    "Forecast",
]
