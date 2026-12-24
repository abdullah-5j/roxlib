"""verox — pre-execution detection forecasting for red teams.

    from veroxlib import forecast
    fc = forecast("T1003.001")                  # or forecast(command="reg save hklm\\sam o")
    print(fc.level, fc.score)                    # e.g. "high 62"
    for r in fc.matched_rules: print(r.level, r.title)
    for a in fc.alternatives: print(a.option, a.expected_delta)

Verox models the *telemetry* a planned offensive action emits (ATT&CK technique
-> data components -> Sysmon/Windows Security events), predicts which detection
rules would fire, scores detectability (explainably), and suggests quieter
alternatives — before execution. It is advisory: it executes nothing and
generates no evasion payloads, which also makes it a purple-team bridge.

Importing verox configures no logging and opens no sockets.
"""

import logging

from . import authorization, cli, engagement, exceptions, foresight, kb, ledger, scope
from ._logging import get_run_id, new_run_id, set_run_id, setup_logger
from .authorization import Authorization
from .engagement import Engagement
from .exceptions import (
    ClassificationError,
    DependencyError,
    KnowledgeError,
    RulesetError,
    ScopeError,
    UnknownTechnique,
    VeroxError,
)
from .foresight import Forecast, forecast, forecast_command, forecast_technique
from .ledger import OperationLedger
from .scope import Scope, use_scope

logging.getLogger("verox").addHandler(logging.NullHandler())

__all__ = [
    "forecast",
    "forecast_technique",
    "forecast_command",
    "Forecast",
    "OperationLedger",
    "Scope",
    "use_scope",
    "Engagement",
    "Authorization",
    "engagement",
    "authorization",
    "foresight",
    "ledger",
    "scope",
    "kb",
    "cli",
    "exceptions",
    "setup_logger",
    "new_run_id",
    "set_run_id",
    "get_run_id",
    "VeroxError",
    "KnowledgeError",
    "UnknownTechnique",
    "ClassificationError",
    "RulesetError",
    "ScopeError",
    "DependencyError",
    "__version__",
]

__version__ = "0.2.0"
__author__ = "Verox"
