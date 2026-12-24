"""The Engagement — the spine a red-team operator runs an authorized op from.

An :class:`Engagement` ties together the administrative lifecycle of an authorized
engagement, offline and scriptable:

- **who/what/when**: name, client, operator, authorization reference, dates;
- **authorization**: a hardened :class:`veroxlib.authorization.Authorization`
  (assets, exclusions, expiry, testing windows, emergency stop) that every
  operation is checked against;
- **operations ledger**: a tamper-evident record of what the operator did
  (reusing :class:`veroxlib.ledger.OperationLedger`);
- **Foresight pre-flight**: ``engagement.forecast(action)`` runs the detection
  forecaster *and* records the planned action to the ledger — the red-team OPSEC
  check, in context;
- **persistence**: everything lives under a working directory so an engagement
  can be saved, reopened, and handed over.

It performs no offensive actions itself — it is the authorization, accountability
and OPSEC layer around whatever tools the operator uses.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import foresight as _foresight
from ._logging import get_run_id, new_run_id
from .authorization import Authorization
from .exceptions import VeroxError
from .ledger import OperationLedger


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Engagement:
    name: str
    client: str = ""
    operator: str = ""
    authorization: Authorization = field(default_factory=Authorization)
    workdir: str = "."
    created_at: str = field(default_factory=_now_iso)
    run_id: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    _ledger: Optional[OperationLedger] = None

    # ---- lifecycle ----
    @classmethod
    def create(
        cls,
        name: str,
        *,
        client: str = "",
        operator: str = "",
        scope: Optional[List[str]] = None,
        exclusions: Optional[List[str]] = None,
        starts: Any = None,
        expires: Any = None,
        windows: Optional[List[str]] = None,
        authorization: Optional[str] = None,
        workdir: Optional[str] = None,
        strict: bool = False,
    ) -> "Engagement":
        auth = Authorization.create(
            assets=scope, exclusions=exclusions, starts=starts, expires=expires,
            windows=windows, authorization_ref=authorization, strict=strict,
        )
        wd = workdir or f"./{_slug(name)}"
        eng = cls(
            name=name, client=client, operator=operator, authorization=auth,
            workdir=wd, run_id=get_run_id() or new_run_id("eng"),
        )
        Path(wd).mkdir(parents=True, exist_ok=True)
        eng.save()
        return eng

    @property
    def ledger(self) -> OperationLedger:
        if self._ledger is None:
            self._ledger = OperationLedger(str(Path(self.workdir) / "operations.jsonl"))
        return self._ledger

    # ---- authorization guard ----
    def authorize(self, target: str) -> None:
        """Raise :class:`ScopeError` if ``target`` is not authorized right now."""
        self.authorization.check(target)

    def allows(self, target: str) -> bool:
        return self.authorization.allows(target)

    def emergency_stop(self, *, reason: str = "") -> "Engagement":
        self.authorization.emergency_stop(reason=reason, actor=self.operator or "operator")
        self.ledger.record_event(action="emergency_stop", note=reason, actor=self.operator)
        self.save()
        return self

    def resume(self) -> "Engagement":
        self.authorization.resume(actor=self.operator or "operator")
        self.ledger.record_event(action="resume", actor=self.operator)
        self.save()
        return self

    # ---- operations ----
    def record_operation(self, description: str, *, target: Optional[str] = None, outcome: Optional[str] = None, enforce_scope: bool = True) -> None:
        """Record an operation the operator performed. If ``target`` is given and
        ``enforce_scope`` is set, the target must be authorized (else ScopeError)."""
        if target and enforce_scope:
            self.authorize(target)
        self.ledger.record_event(action="operation", note=description, actor=self.operator, target=target, outcome=outcome)
        self.save()

    def forecast(self, action: Optional[str] = None, *, record: bool = True, **kwargs: Any):
        """Foresight pre-flight: forecast an action's detectability and (by default)
        record it to the engagement ledger. Returns the :class:`Forecast`."""
        fc = _foresight.forecast(action, **kwargs)
        if record:
            self.ledger.record(fc, actor=self.operator, note="foresight")
            self.save()
        return fc

    def verify(self) -> bool:
        """Verify the operation ledger's hash chain is intact."""
        return self.ledger.verify()

    # ---- persistence ----
    def _manifest_path(self) -> Path:
        return Path(self.workdir) / "engagement.json"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "client": self.client,
            "operator": self.operator,
            "created_at": self.created_at,
            "run_id": self.run_id,
            "workdir": self.workdir,
            "authorization": self.authorization.to_dict(),
            "metadata": dict(self.metadata),
        }

    def save(self) -> None:
        Path(self.workdir).mkdir(parents=True, exist_ok=True)
        self._manifest_path().write_text(json.dumps(self.to_dict(), indent=2, default=str), encoding="utf-8")

    @classmethod
    def load(cls, workdir: str) -> "Engagement":
        manifest = Path(workdir) / "engagement.json"
        if not manifest.exists():
            raise VeroxError(f"No engagement found at {workdir}")
        d = json.loads(manifest.read_text(encoding="utf-8"))
        eng = cls(
            name=d.get("name", ""),
            client=d.get("client", ""),
            operator=d.get("operator", ""),
            authorization=Authorization.from_dict(d.get("authorization", {})),
            workdir=workdir,
            created_at=d.get("created_at", _now_iso()),
            run_id=d.get("run_id", ""),
            metadata=d.get("metadata", {}),
        )
        return eng

    def summary(self) -> Dict[str, Any]:
        ops = self.ledger.entries()
        return {
            "name": self.name,
            "client": self.client,
            "operator": self.operator,
            "active": self.authorization.is_active(),
            "emergency_stopped": self.authorization.emergency_stopped,
            "operations": len(ops),
            "ledger_intact": self.verify(),
            "assets": len(self.authorization.assets.hosts) + len(self.authorization.assets.wildcards) + len(self.authorization.assets.networks),
            "exclusions": len(self.authorization.exclusions.hosts) + len(self.authorization.exclusions.wildcards) + len(self.authorization.exclusions.networks),
        }


def _slug(text: str) -> str:
    out = "".join(c if c.isalnum() else "-" for c in (text or "engagement").strip().lower())
    while "--" in out:
        out = out.replace("--", "-")
    return out.strip("-") or "engagement"


__all__ = ["Engagement"]
