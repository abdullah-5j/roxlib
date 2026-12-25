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

import copy
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from . import foresight as _foresight
from ._locking import file_lock, read_text_retry, replace_retry
from .authorization import Authorization
from .exceptions import AuthorizationError, EngagementError, ScopeError
from .ledger import OperationLedger, VerificationResult

if TYPE_CHECKING:
    from .cleanup import CleanupItem, CleanupTracker
    from .evidence import Evidence, EvidenceVault
    from .findings import Finding, FindingStore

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
    closed_at: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    _ledger: Optional[OperationLedger] = field(default=None, repr=False)
    _evidence: Optional["EvidenceVault"] = field(default=None, repr=False)
    _cleanup: Optional["CleanupTracker"] = field(default=None, repr=False)
    _findings: Optional["FindingStore"] = field(default=None, repr=False)
    _auth_unavailable: Optional[str] = field(default=None, repr=False)
    # Manifest fields this session has deliberately changed and may persist.
    # None means "write the whole manifest" (creation / authoritative writes).
    _dirty_fields: Optional[set] = field(default_factory=set, repr=False)
    # Snapshot of metadata at load/save, so save() can persist only the keys this
    # session changed (merging with concurrent key changes) — an in-place edit to
    # engagement.metadata followed by save() survives, like the 0.7.3 behaviour.
    _metadata_baseline: Dict[str, Any] = field(default_factory=dict, repr=False)
    _closing: Optional[tuple] = field(default=None, repr=False)   # (force, reason) during close()
    _closing_blocked: bool = field(default=False, repr=False)      # set by the locked recheck

    def __post_init__(self) -> None:
        self._metadata_baseline = copy.deepcopy(self.metadata)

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
        wdp = Path(wd)
        manifest = wdp / "engagement.json"
        # Validate authorization up front (may raise in strict mode) — no disk effect.
        auth = Authorization.create(
            assets=scope, exclusions=exclusions, starts=starts, expires=expires,
            windows=windows, authorization_ref=authorization, strict=strict,
        )
        eng = cls(name=name, client=client, operator=operator, authorization=auth, workdir=wd)
        Path(wd).mkdir(parents=True, exist_ok=True)
        # Creation/replacement is serialized with mutations through the shared
        # engagement lock, and the data/identity checks are held through the
        # manifest write — so a concurrent writer can neither slip a row into the
        # engagement being replaced nor have its in-flight write adopted here.
        with file_lock(eng._lock_path()):
            residue = [p.name for p in (wdp / "operations.jsonl", wdp / "findings.jsonl",
                                        wdp / "cleanup.jsonl", wdp / "evidence" / "index.jsonl")
                       if p.is_file() and p.stat().st_size > 0]
            if residue:
                raise EngagementError(
                    f"directory already contains engagement data at {wd} "
                    f"({', '.join(sorted(residue))}); use a clean directory"
                )
            if manifest.exists() and not overwrite:
                raise EngagementError(
                    f"an engagement already exists at {wd}; load() it, or pass overwrite=True to replace it"
                )
            eng._dirty_fields = None  # authoritative full write: this session defines the engagement
            eng._write_manifest_locked()
        eng._dirty_fields = set()
        eng._metadata_baseline = copy.deepcopy(eng.metadata)
        return eng

    @property
    def ledger(self) -> OperationLedger:
        if self._ledger is None:
            self._ledger = OperationLedger(
                str(Path(self.workdir) / "operations.jsonl"),
                engagement_id=self.engagement_id, session_id=self.run_id,
                guard=self._assert_identity, lock_path=self._lock_path(),
            )
        return self._ledger

    def _assert_identity(self) -> None:
        """Reject a write from a stale handle: the engagement persisted at this
        workdir must still be the one this session is bound to. Called inside each
        store's write lock, before any blob/row/ledger record is written. Reads
        the manifest without taking the manifest lock (no nested locks)."""
        mp = self._manifest_path()
        text = read_text_retry(mp)
        if text is None:
            raise EngagementError("engagement manifest is missing; refusing to write with a stale handle")
        try:
            disk_id = json.loads(text).get("engagement_id")
        except ValueError:
            raise EngagementError("engagement manifest is unreadable; refusing to write") from None
        if disk_id != self.engagement_id:
            raise EngagementError(
                f"stale engagement handle: bound to {self.engagement_id[:12]}, "
                f"but the manifest now holds {str(disk_id)[:12]} (engagement was replaced)"
            )

    @property
    def evidence(self) -> "EvidenceVault":
        """The engagement's evidence vault (created on first access)."""
        if self._evidence is None:
            from .evidence import EvidenceVault
            self._evidence = EvidenceVault(
                root=str(Path(self.workdir) / "evidence"),
                engagement_id=self.engagement_id, operator=self.operator,
                guard=self._assert_identity, lock_path=self._lock_path(),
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

    @property
    def cleanup(self) -> "CleanupTracker":
        """The engagement's cleanup tracker (created on first access).

        Status changes are mirrored to the operation ledger via ``on_event``.
        """
        if self._cleanup is None:
            from .cleanup import CleanupTracker
            self._cleanup = CleanupTracker(
                path=str(Path(self.workdir) / "cleanup.jsonl"),
                engagement_id=self.engagement_id,
                on_event=self._log_ledger_event,
                guard=self._assert_identity, lock_path=self._lock_path(),
            )
        return self._cleanup

    def _log_ledger_event(self, action: str, note: str) -> None:
        self.ledger.record_event(action=action, note=note)

    @property
    def findings(self) -> "FindingStore":
        """The engagement's finding store (created on first access)."""
        if self._findings is None:
            from .findings import FindingStore
            self._findings = FindingStore(
                path=str(Path(self.workdir) / "findings.jsonl"),
                engagement_id=self.engagement_id,
                on_event=self._log_ledger_event,
                guard=self._assert_identity, lock_path=self._lock_path(),
            )
        return self._findings

    def add_finding(self, title: str, **kwargs: Any) -> "Finding":
        """Add a finding (deduplicated by default); logged to the ledger."""
        return self.findings.add(title, **kwargs)

    def link_evidence(self, finding_id: str, evidence_id: str) -> "Finding":
        """Link a piece of evidence to a finding, updating both subsystems.

        The evidence id is validated against the vault, the link is stored on the
        finding, and the reverse link is recorded on the evidence record.
        """
        ev = self.evidence.get(evidence_id)       # raises EvidenceError if unknown
        f = self.findings.link_evidence(finding_id, ev.id)
        self.evidence.relate_finding(ev.id, f.id)
        return f

    def retest_finding(self, finding_id: str, outcome: str, **kwargs: Any) -> "Finding":
        """Record a retest result for a finding (updates status accordingly)."""
        return self.findings.retest(finding_id, outcome, **kwargs)

    def assign_finding(self, finding_id: str, operator: str) -> "Finding":
        """Assign a finding to an operator (logged to the ledger)."""
        return self.findings.assign(finding_id, operator)

    def assign_cleanup(self, item_id: str, operator: str) -> "CleanupItem":
        """Assign a cleanup item to an operator (logged to the ledger)."""
        return self.cleanup.assign(item_id, operator)

    def set_operator(self, operator: str) -> None:
        """Change the lead operator (e.g. a shift handover); logged and persisted.

        Reconciles authorization from disk first, so a stale session changing the
        operator cannot clobber a newer emergency stop (or other authorization
        change) made by another session.
        """
        self._sync_authorization_from_disk()
        if self._auth_unavailable:
            raise EngagementError(f"cannot change operator: {self._auth_unavailable}")
        old = self.operator
        self.operator = operator
        self._dirty_fields = {"operator"}
        self.save()
        self.ledger.record_event(action="operator_changed", note=f"{old or '-'} -> {operator}")

    def handover(self, *, redact: bool = False) -> str:
        """A human-readable handover summary for the next operator."""
        from .collaboration import build_handover, format_handover
        return format_handover(build_handover(self, redact=redact))

    def handover_data(self, *, redact: bool = False) -> Dict[str, Any]:
        """The handover summary as structured data."""
        from .collaboration import build_handover
        return build_handover(self, redact=redact)

    def report(self, *, fmt: str = "markdown", audience: str = "technical",
               redact: bool = False) -> str:
        """Render a deliverable from the engagement record.

        ``fmt`` is one of json/markdown/html; ``audience`` is executive or
        technical; ``redact`` runs free-text through the secret/PII redactor.
        Returns the rendered text (nothing is written or logged).
        """
        from .reporting import render_report
        return render_report(self, fmt=fmt, audience=audience, redact=redact)

    def export_report(self, path: str, *, fmt: Optional[str] = None,
                      audience: str = "technical", redact: bool = False) -> str:
        """Render a report and write it to ``path`` (format inferred from the
        extension if ``fmt`` is omitted); records the export in the ledger."""
        if fmt is None:
            ext = Path(path).suffix.lower()
            fmt = {".json": "json", ".md": "markdown", ".markdown": "markdown",
                   ".html": "html", ".htm": "html"}.get(ext, "markdown")
        text = self.report(fmt=fmt, audience=audience, redact=redact)
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        self.ledger.record_event(
            action="report_exported",
            note=f"{audience} {fmt}{' redacted' if redact else ''} -> {out.name}",
        )
        return str(out)

    def register_cleanup(self, description: str, **kwargs: Any) -> "CleanupItem":
        """Register a temporary change that must be reversed before closure."""
        kwargs.setdefault("owner", self.operator)
        return self.cleanup.register(description, **kwargs)

    def close(self, *, force: bool = False, reason: Optional[str] = None, by: str = "") -> None:
        """Close the engagement — refused while mandatory cleanup is outstanding.

        An engagement stays incomplete until every mandatory cleanup item has
        been restored/verified or explicitly waived. ``force=True`` with an
        explicit ``reason`` closes despite outstanding items and records that the
        residual exposure was accepted.
        """
        # The final read of mandatory cleanup, the force/override check, and the
        # persisted closure are one coordinated operation under the engagement lock
        # (performed inside _write_manifest_locked via self._closing): a mandatory
        # item registered by another session before the closure commits blocks the
        # close, and a rejected close leaves in-memory and on-disk state unchanged
        # and emits no close event.
        # Refuse an ordinary close if the operation ledger is already damaged, so
        # the mandatory close event could be appended: fail BEFORE committing the
        # manifest, leaving prior manifest bytes, in-memory state and pending edits
        # untouched, rather than persisting a closure the ledger cannot record. A
        # missing or genuinely empty ledger is appendable, so the valid first-close
        # path is preserved. (This is NOT a blanket "state must wait for logging"
        # rule — only close pre-checks, because it both persists and then logs.)
        self.ledger.ensure_appendable()
        prev_closed = self.closed_at
        # Capture the pending-field state so a rejected close restores it exactly:
        # a failed close must not leave ``closed_at`` marked dirty, or a later
        # unrelated save() would replay the abandoned closure (clobbering a
        # closure another session legitimately committed in the meantime).
        prev_dirty = self._dirty_fields if self._dirty_fields is None else set(self._dirty_fields)
        self.closed_at = _now_iso()
        if self._dirty_fields is None:
            self._dirty_fields = {"closed_at"}
        else:
            # Preserve any legitimate edits already pending; just add closed_at.
            self._dirty_fields = set(self._dirty_fields) | {"closed_at"}
        self._closing = (force, reason)
        self._closing_blocked = False
        try:
            self._write_manifest()  # re-checks cleanup under the lock; raises if blocked
            forced = bool(self._closing_blocked)
        except BaseException:
            self.closed_at = prev_closed
            self._dirty_fields = prev_dirty
            raise
        finally:
            self._closing = None
        if forced:
            self.ledger.record_event(
                action="engagement_closed_with_exceptions",
                note=f"forced close with outstanding cleanup: {reason}",
            )
        else:
            self.ledger.record_event(action="engagement_closed", note=reason or "all cleanup resolved")

    # ---- authorization guard (disk is authoritative) ----
    def _sync_authorization_from_disk(self) -> None:
        """Reload authorization from the manifest, which is the source of truth.

        Fails safe: if the manifest is missing, unreadable, not valid JSON, or has
        no authorization block, the engagement is marked unavailable so scope
        checks DENY rather than fall back to a possibly-stale permissive copy.
        """
        mp = self._manifest_path()
        try:
            text = read_text_retry(mp)
            if text is None:
                raise EngagementError(f"engagement manifest missing at {mp}")
            d = json.loads(text)
            if not isinstance(d, dict) or "authorization" not in d:
                raise EngagementError("engagement manifest has no authorization block")
            self.authorization = Authorization.from_dict(d["authorization"])
            self._auth_unavailable = None
        except (OSError, ValueError, AuthorizationError, EngagementError) as e:
            self._auth_unavailable = str(e)

    def authorize(self, target: str) -> None:
        """Raise :class:`ScopeError` if ``target`` is not authorized right now."""
        self._sync_authorization_from_disk()
        if self._auth_unavailable:
            raise ScopeError(f"Blocked: authorization unavailable ({self._auth_unavailable})")
        self.authorization.check(target)

    def allows(self, target: str) -> bool:
        self._sync_authorization_from_disk()
        if self._auth_unavailable:
            return False
        return self.authorization.allows(target)

    def emergency_stop(self, *, reason: str = "") -> "Engagement":
        self._sync_authorization_from_disk()
        self.authorization.emergency_stop(reason=reason, actor=self.operator or "operator")
        self._dirty_fields = {"authorization"}  # deliberately changing authorization
        self._write_manifest()
        self.ledger.record_event(action="emergency_stop", note=reason, actor=self.operator)
        return self

    def resume(self) -> "Engagement":
        self._sync_authorization_from_disk()
        self.authorization.resume(actor=self.operator or "operator")
        self._dirty_fields = {"authorization"}  # deliberately changing authorization
        self._write_manifest()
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

    def _lock_path(self) -> str:
        # One coordination lock per engagement working directory, shared by every
        # writer (manifest, ledger, findings, cleanup, evidence) and by
        # creation/replacement, so all mutations on a workdir serialize.
        return str(Path(self.workdir) / ".rox")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "manifest_schema": MANIFEST_SCHEMA,
            "engagement_id": self.engagement_id,
            "name": self.name,
            "client": self.client,
            "operator": self.operator,
            "created_at": self.created_at,
            "closed_at": self.closed_at,
            "run_id": self.run_id,
            "workdir": self.workdir,
            "authorization": self.authorization.to_dict(),
            "metadata": dict(self.metadata),
        }

    def _write_manifest(self) -> None:
        """Acquire the engagement lock and persist the manifest (see
        :meth:`_write_manifest_locked`)."""
        with file_lock(self._lock_path()):
            self._write_manifest_locked()
        self._dirty_fields = set()
        self._metadata_baseline = copy.deepcopy(self.metadata)

    def _write_manifest_locked(self) -> None:
        """Persist the manifest; the engagement lock must already be held.

        Two modes, kept strictly separate:

        * **Creation / authoritative** (``_dirty_fields is None``) writes the full
          document — this session defines the engagement.
        * **Bound update** (a set of dirty fields) requires a *readable, valid*
          manifest on disk, with an engagement id matching this session and a
          valid authorization block. If any of those is missing/damaged the update
          is refused and nothing is written, so an ordinary save can never restore
          stale authorization over a damaged manifest, nor write into a
          replacement engagement. Only the named fields are written back (plus a
          key-level metadata merge), preserving concurrent changes by others.
        """
        mp = self._manifest_path()
        Path(self.workdir).mkdir(parents=True, exist_ok=True)
        full = self.to_dict()

        base: Optional[Dict[str, Any]] = None
        try:
            raw = read_text_retry(mp)
            if raw is not None:
                b = json.loads(raw)
                if isinstance(b, dict):
                    base = b
        except (OSError, ValueError):
            base = None

        if self._dirty_fields is None:
            doc = full
        else:
            if base is None:
                raise EngagementError(
                    "refusing update: engagement manifest is missing or unreadable "
                    "(explicit recovery required)"
                )
            disk_id = base.get("engagement_id")
            if not disk_id or disk_id != self.engagement_id:
                raise EngagementError(
                    f"refusing update: manifest identity {str(disk_id)[:12]!r} does not match "
                    f"the bound session {self.engagement_id[:12]!r}"
                )
            try:
                Authorization.from_dict(base["authorization"])
            except (KeyError, TypeError, AuthorizationError) as exc:
                raise EngagementError(f"refusing update: manifest has no valid authorization ({exc})") from None
            if self._closing is not None:
                # Final mandatory-cleanup check, coordinated with the closure write
                # under this same lock (a concurrent registration before commit
                # blocks the close). No second lock is acquired: reload only reads.
                force, reason = self._closing
                self.cleanup.reload()
                blockers = self.cleanup.outstanding()
                if blockers and not force:
                    ids = ", ".join(b.id[:8] for b in blockers)
                    raise EngagementError(
                        f"cannot close: {len(blockers)} mandatory cleanup item(s) outstanding ({ids}). "
                        f"Restore/verify them, waive them, or close(force=True, reason=...)."
                    )
                if blockers and force and not reason:
                    raise EngagementError("closing with outstanding cleanup requires an explicit reason")
                self._closing_blocked = bool(blockers)
            doc = dict(base)
            for k in self._dirty_fields:
                doc[k] = full[k]
            # Metadata merged at key level against this session's deep-copied
            # baseline: in-place edits survive, a missing key differs from an
            # explicit None, and keys another session added are preserved.
            disk_md = dict(base.get("metadata") or {})
            for key, val in self.metadata.items():
                if key not in self._metadata_baseline or self._metadata_baseline[key] != val:
                    disk_md[key] = val
            for key in self._metadata_baseline:
                if key not in self.metadata:
                    disk_md.pop(key, None)
            doc["metadata"] = disk_md

        tmp = mp.with_name("engagement.json.tmp")
        tmp.write_text(json.dumps(doc, indent=2, default=str), encoding="utf-8")
        replace_retry(tmp, mp)  # atomic swap
        self.metadata = copy.deepcopy(doc.get("metadata") or {})
        self._metadata_baseline = copy.deepcopy(self.metadata)

    def save(self) -> None:
        """Persist deliberate field changes without clobbering another session's.

        See :meth:`_write_manifest`. A bare ``save()`` with nothing marked dirty
        writes the on-disk document straight back, preserving concurrent changes.
        """
        self._write_manifest()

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
            closed_at=d.get("closed_at"),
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
            "closed_at": self.closed_at,
            "cleanup": self.cleanup.summary(),
            "findings": self.findings.summary(),
        }


def _slug(text: str) -> str:
    out = "".join(c if c.isalnum() else "-" for c in (text or "engagement").strip().lower())
    while "--" in out:
        out = out.replace("--", "-")
    return out.strip("-") or "engagement"


__all__ = ["Engagement"]
