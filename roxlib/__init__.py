"""roxlib — an offline SDK for running authorized red-team engagements.

    from roxlib import Engagement
    eng = Engagement.create("Phoenix", client="ACME", operator="abdullah",
                            scope=["*.acme.test"], exclusions=["vpn.acme.test"])
    eng.add_evidence("screenshot.png", description="admin panel", classification="confidential")
    fc = eng.forecast("T1003.001")               # OPSEC pre-flight before you act
    print(eng.summary())

roxlib gives an operator one accountable place for the administrative lifecycle of
an authorized engagement: scope/authorization enforcement (assets, exclusions,
expiry, testing windows, emergency stop), a tamper-evident hash-chained operation
ledger, a local evidence vault (integrity, attribution, optional encryption,
redaction, portable archives), and a pre-execution detection *forecast* that
estimates how loud a planned action is before it runs.

It is advisory and administrative: it executes no attacks and generates no
evasion payloads. Importing roxlib configures no logging and opens no sockets.
"""

import logging

from . import (
    authorization,
    cleanup,
    cli,
    collaboration,
    engagement,
    evidence,
    exceptions,
    findings,
    foresight,
    kb,
    ledger,
    reporting,
    scope,
)
from ._logging import get_run_id, new_run_id, set_run_id, setup_logger
from .authorization import Authorization
from .cleanup import CleanupItem, CleanupStatus, CleanupTracker
from .engagement import Engagement
from .evidence import Evidence, EvidenceVault, redact_text
from .exceptions import (
    ClassificationError,
    CleanupError,
    DependencyError,
    EvidenceError,
    FindingError,
    KnowledgeError,
    RoxError,
    RulesetError,
    ScopeError,
    UnknownTechnique,
)
from .findings import Finding, FindingStatus, FindingStore, Severity
from .foresight import Forecast, forecast, forecast_command, forecast_technique
from .ledger import OperationLedger
from .scope import Scope, use_scope

logging.getLogger("rox").addHandler(logging.NullHandler())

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
    "Evidence",
    "EvidenceVault",
    "redact_text",
    "CleanupItem",
    "CleanupStatus",
    "CleanupTracker",
    "Finding",
    "FindingStore",
    "FindingStatus",
    "Severity",
    "engagement",
    "authorization",
    "evidence",
    "cleanup",
    "findings",
    "reporting",
    "collaboration",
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
    "RoxError",
    "KnowledgeError",
    "UnknownTechnique",
    "ClassificationError",
    "RulesetError",
    "ScopeError",
    "EvidenceError",
    "CleanupError",
    "FindingError",
    "DependencyError",
    "__version__",
]

__version__ = "0.7.11"
__author__ = "abdullah-5j"
