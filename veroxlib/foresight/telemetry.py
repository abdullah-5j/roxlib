"""Expand a technique's ATT&CK data components into concrete sensor events."""

from __future__ import annotations

from typing import List

from .knowledge import Knowledge
from .model import TelemetryEvent


def telemetry_for_technique(tid: str, knowledge: Knowledge) -> List[TelemetryEvent]:
    return knowledge.telemetry_for_components(knowledge.components_for(tid))


def telemetry_for_components(components: List[str], knowledge: Knowledge) -> List[TelemetryEvent]:
    return knowledge.telemetry_for_components(components)


__all__ = ["telemetry_for_technique", "telemetry_for_components"]
