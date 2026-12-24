"""Verox Foresight — pre-execution detection forecasting.

    from veroxlib.foresight import forecast
    fc = forecast("T1003.001")           # or forecast(command="reg save hklm\\sam out")
    print(fc.score, fc.level)
    for r in fc.matched_rules: print(r.level, r.title)
    for a in fc.alternatives: print(a.option, a.expected_delta)

The engine models the *telemetry* a planned action emits (ATT&CK technique ->
data components -> concrete Sysmon/Windows Security events) and predicts which
detection rules would apply — it never string-matches attacker-controlled input,
and it executes nothing.
"""

from __future__ import annotations

from .forecast import forecast, forecast_command, forecast_technique
from .model import (
    Alternative,
    Forecast,
    Indicator,
    RuleMatch,
    ScoreContribution,
    TechniqueRef,
    TelemetryEvent,
)

__all__ = [
    "forecast",
    "forecast_technique",
    "forecast_command",
    "Forecast",
    "TechniqueRef",
    "TelemetryEvent",
    "Indicator",
    "RuleMatch",
    "Alternative",
    "ScoreContribution",
]
