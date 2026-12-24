"""The public Foresight API: turn a planned action into a detection forecast."""

from __future__ import annotations

from typing import List, Optional

from ..exceptions import ClassificationError, UnknownTechnique
from .alternatives import alternatives_for
from .classify import classify_command, looks_like_technique
from .knowledge import SUPPORTED_PLATFORMS, Knowledge, load_knowledge
from .model import Forecast, Indicator, RuleMatch, TechniqueRef, TelemetryEvent
from .score import score_forecast
from .sigma import load_sigma_ruleset, match_seed_rules, match_sigma_rules


def _dedupe(seq: List[str]) -> List[str]:
    seen: set = set()
    out: List[str] = []
    for x in seq:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def forecast(
    action: Optional[str] = None,
    *,
    technique: Optional[str] = None,
    command: Optional[str] = None,
    ruleset: Optional[str] = None,
    platform: str = "windows",
    knowledge_path: Optional[str] = None,
) -> Forecast:
    """Forecast what a defender would see for a planned action.

    Provide exactly one of: a positional ``action`` (auto-detected as a technique
    id like ``T1003.001`` or otherwise a modeled command), ``technique=`` or
    ``command=``. ``ruleset`` optionally points at a SigmaHQ rule directory to
    match against your own detection coverage (needs the ``[sigma]`` extra).
    """
    k: Knowledge = load_knowledge(knowledge_path, platform=platform)

    if technique is None and command is None and action is not None:
        if looks_like_technique(action):
            technique = action
        else:
            command = action
    label = (technique or command or action or "").strip()
    notes: List[str] = []
    ruleset_name = "verox-seed"

    if technique is not None:
        tid = technique.strip().upper()
        if not k.has_technique(tid):
            raise UnknownTechnique(f"Technique {tid!r} is not in the knowledge pack (v{k.version})")
        technique_ids = [tid]
    elif command is not None:
        technique_ids = classify_command(command, k)
    else:
        raise ClassificationError("Provide a technique id, a command, or a positional action")

    if not technique_ids:
        return Forecast(
            action=label,
            unknown=True,
            platform=platform,
            ruleset=ruleset_name,
            notes=["No known technique matched this action in the current knowledge pack; forecast unavailable."],
        )

    techniques: List[TechniqueRef] = [k.technique_ref(t) for t in technique_ids]
    components = _dedupe([c for t in technique_ids for c in k.components_for(t)])
    telemetry: List[TelemetryEvent] = k.telemetry_for_components(components)
    indicators: List[Indicator] = [ind for t in technique_ids for ind in k.indicators_for(t)]

    rules: List[RuleMatch] = match_seed_rules(k, technique_ids)
    if ruleset and ruleset not in ("verox-seed", ""):
        name, sigma_rules = load_sigma_ruleset(ruleset)
        rules += match_sigma_rules(sigma_rules, name, technique_ids)
        ruleset_name = f"verox-seed + {name}"
        notes.append(f"Imported {len(sigma_rules)} rule(s) from {name}.")

    score, level, breakdown = score_forecast(rules, indicators)
    if knowledge_path is None and platform not in SUPPORTED_PLATFORMS:
        notes.append(f"No bundled pack for '{platform}'; using the Windows pack. "
                     f"Supported platforms: {', '.join(SUPPORTED_PLATFORMS)} (roadmap: macos, cloud).")

    return Forecast(
        action=label,
        techniques=techniques,
        telemetry=telemetry,
        indicators=indicators,
        matched_rules=rules,
        alternatives=alternatives_for(technique_ids, k),
        score=score,
        level=level,
        score_breakdown=breakdown,
        ruleset=ruleset_name,
        platform=platform,
        notes=notes,
    )


def forecast_technique(technique: str, **kwargs) -> Forecast:
    return forecast(technique=technique, **kwargs)


def forecast_command(command: str, **kwargs) -> Forecast:
    return forecast(command=command, **kwargs)


__all__ = ["forecast", "forecast_technique", "forecast_command"]
