"""The Engagement — the spine a red-team operator runs an authorized op from.

An :class:`Engagement` ties together the administrative lifecycle of an authorized
engagement, offline and scriptable:

- **identity**: a permanent ``engagement_id`` (distinct from the per-process
  session ``run_id``) so records can never be mixed between engagements;
- **authorization**: a hardened :class:`roxlib.authorization.Authorization`
  (assets, exclusions, expiry, testing windows, emergency stop) that every
  operation is checked against — re-read from disk at decision time, so a stop
  persisted by another session is always honoured;
- **operations ledger**: a reliably-verifiable record of what the operator did;
- **Foresight pre-flight**: ``engagement.forecast(action)`` forecasts detection
  *and* records the planned action — the red-team OPSEC check, in context;
- **persistence**: an atomically-written manifest under a working directory, so an
  engagement can be saved, reopened, and handed over without corruption.

It performs no offensive actions itself.
"""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from . import foresight as _foresight
from .authorization import Authorization
from .exceptions import AuthorizationError, EngagementError
from .ledger import OperationLedger, VerificationResult

if TYPE_CHECKING:
    from .evidence import Evidence, EvidenceVault

MANIFEST_SCHEMA = 1


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Engagement:
    name: str
    client: str = ""
    operator: str = ""
    authorization: Authorization = field(default_factory=Authorization)
    workdir: str = "."
    engagement_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    created_at: str = field(default_factory=_now_iso)
    run_id: str = field(default_factory=lambda: uuid.uuid4().hex)  # per-process session id, independent per engagement
    metadata: Dict[str, Any] = field(default_factory=dict)
    _ledger: Optional[OperationLedger] = field(default=None, repr=False)
    _evidence: Optional["EvidenceVault"] = field(default=None, repr=False)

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
        strict: bool = True,
        overwrite: bool = False,
    ) -> "Engagement":
        """Create a new engagement under ``workdir``.

        ``strict`` defaults to True: a new engagement must declare at least one
        authorized asset (pass ``strict=False`` for an exploratory, permissive
        policy). Refuses to initialise over an existing engagement unless
        ``overwrite=True``.
        """
        wd = workdir or f"./{_slug(name)}"
        manifest = Path(wd) / "engagement.json"
        if manifest.exists() and not overwrite:
            raise EngagementError(
                f"an engagement already exists at {wd}; load() it, or pass overwrite=True to replace it"
            )
        auth = Authorization.create(
            assets=scope, exclusions=exclusions, starts=starts, expires=expires,
            windows=windows, authorization_ref=authorization, strict=strict,
        )
        eng = cls(name=name, client=client, operator=operator, authorization=auth, workdir=wd)
        Path(wd).mkdir(parents=True, exist_ok=True)
        eng.save()
        return eng

    @property
    def ledger(self) -> OperationLedger:
        if self._ledger is None:
            self._ledger = OperationLedger(
                str(Path(self.workdir) / "operations.jsonl"),
                engagement_id=self.engagement_id, session_id=self.run_id,
            )
        return self._ledger

    @property
    def evidence(self) -> "EvidenceVault":
        """The engagement's evidence vault (created on first access)."""
        if self._evidence is None:
            from .evidence import EvidenceVault
            self._evidence = EvidenceVault(
                root=str(Path(self.workdir) / "evidence"),
                engagement_id=self.engagement_id, operator=self.operator,
            )
        return self._evidence

    def add_evidence(self, file: str, **kwargs: Any) -> "Evidence":
        """Add evidence and record the acquisition in the operation ledger.

        A thin accountable wrapper over ``self.evidence.add(...)``: the blob and
        its metadata go to the vault, and a non-reversible note that evidence was
        captured is appended to the hash-chained ledger.
        """
        ev = self.evidence.add(file, **kwargs)
        self.ledger.record_event(
            action="evidence_added",
            note=f"{ev.id} {ev.classification} {ev.original_filename} sha256={ev.sha256[:12]}",
        )
        return ev

    # ---- authorization guard (disk is authoritative) ----
    def _sync_authorization_from_disk(self) -> None:
        mp = self._manifest_path()
        if not mp.exists():
            return
        try:
            d = json.loads(mp.read_text(encoding="utf-8"))
            self.authorization = Authorization.from_dict(d.get("authorization", {}))
        except (OSError, ValueError, AuthorizationError):
            pass  # keep the in-memory authorization if the manifest is unreadable

    def authorize(self, target: str) -> None:
        """Raise :class:`ScopeError` if ``target`` is not authorized right now."""
        self._sync_authorization_from_disk()
        self.authorization.check(target)

    def allows(self, target: str) -> bool:
        self._sync_authorization_from_disk()
        return self.authorization.allows(target)

    def emergency_stop(self, *, reason: str = "") -> "Engagement":
        self._sync_authorization_from_disk()
        self.authorization.emergency_stop(reason=reason, actor=self.operator or "operator")
        self.save()
        self.ledger.record_event(action="emergency_stop", note=reason, actor=self.operator)
        return self

    def resume(self) -> "Engagement":
        self._sync_authorization_from_disk()
        self.authorization.resume(actor=self.operator or "operator")
        self.save()
        self.ledger.record_event(action="resume", actor=self.operator)
        return self

    # ---- operations ----
    def record_operation(self, description: str, *, target: Optional[str] = None, outcome: Optional[str] = None, enforce_scope: bool = True) -> None:
        if target and enforce_scope:
            self.authorize(target)
        self.ledger.record_event(action="operation", note=description, actor=self.operator, target=target, outcome=outcome)

    def forecast(self, action: Optional[str] = None, *, record: bool = True, **kwargs: Any):
        """Foresight pre-flight: forecast an action's detectability and (by default)
        record it to the engagement ledger. Returns the :class:`Forecast`."""
        fc = _foresight.forecast(action, **kwargs)
        if record:
            self.ledger.record(fc, actor=self.operator, note="foresight")
        return fc

    def verify_detailed(self) -> VerificationResult:
        return self.ledger.verify_detailed()

    def verify(self) -> bool:
        return self.ledger.verify()

    # ---- persistence (atomic) ----
    def _manifest_path(self) -> Path:
        return Path(self.workdir) / "engagement.json"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "manifest_schema": MANIFEST_SCHEMA,
            "engagement_id": self.engagement_id,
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
        tmp = self._manifest_path().with_name("engagement.json.tmp")
        tmp.write_text(json.dumps(self.to_dict(), indent=2, default=str), encoding="utf-8")
        os.replace(tmp, self._manifest_path())  # atomic swap

    @classmethod
    def load(cls, workdir: str) -> "Engagement":
        manifest = Path(workdir) / "engagement.json"
        if not manifest.exists():
            raise EngagementError(f"no engagement found at {workdir}")
        try:
            d = json.loads(manifest.read_text(encoding="utf-8"))
        except ValueError as e:
            raise EngagementError(f"corrupt engagement manifest at {workdir}: {e}") from e
        version = int(d.get("manifest_schema", 0))
        if version > MANIFEST_SCHEMA:
            raise EngagementError(f"engagement manifest schema v{version} is newer than supported (v{MANIFEST_SCHEMA}); upgrade roxlib")
        return cls(
            name=d.get("name", ""),
            client=d.get("client", ""),
            operator=d.get("operator", ""),
            authorization=Authorization.from_dict(d.get("authorization", {})),
            workdir=workdir,
            engagement_id=d.get("engagement_id") or uuid.uuid4().hex,
            created_at=d.get("created_at", _now_iso()),
            metadata=d.get("metadata", {}),
        )

    def summary(self) -> Dict[str, Any]:
        v = self.verify_detailed()
        auth = self.authorization
        return {
            "engagement_id": self.engagement_id,
            "name": self.name,
            "client": self.client,
            "operator": self.operator,
            "active": auth.is_active(),
            "emergency_stopped": auth.emergency_stopped,
            "operations": v.records,
            "ledger_status": v.state.value,
            "assets": len(auth.assets.hosts) + len(auth.assets.wildcards) + len(auth.assets.networks),
            "exclusions": len(auth.exclusions.hosts) + len(auth.exclusions.wildcards) + len(auth.exclusions.networks),
        }


def _slug(text: str) -> str:
    out = "".join(c if c.isalnum() else "-" for c in (text or "engagement").strip().lower())
    while "--" in out:
        out = out.replace("--", "-")
    return out.strip("-") or "engagement"


__all__ = ["Engagement"]
