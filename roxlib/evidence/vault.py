"""The evidence vault: a local, append-only store of engagement evidence.

Each engagement owns one vault directory::

    <workdir>/evidence/
        index.jsonl              one JSON metadata record per piece of evidence
        blobs/<id>/<safe-name>   the stored file (or <name>.enc when encrypted)

Design choices that make it accountable and safe:

* every item gets a unique id, so a stored blob is never overwritten;
* the sha256 of the *plaintext* is recorded, so integrity holds with or without
  encryption and identical files are detected as duplicates (stored once);
* metadata is appended, never rewritten in place;
* nothing is collected automatically — evidence is only what an operator adds;
* large files are hashed and copied in chunks.

Encryption is optional and requires the ``roxlib[vault]`` extra (``cryptography``)
plus an operator-supplied key.
"""

from __future__ import annotations

import contextlib
import json
import mimetypes
import os
import re
import shutil
import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .._locking import file_lock, read_text_retry, replace_retry
from ..exceptions import DependencyError, EvidenceError, LockError
from .integrity import sha256_bytes, sha256_file
from .models import CLASSIFICATIONS, DEFAULT_CLASSIFICATION, Evidence
from .retention import is_expired, retain_until

_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_name(name: str) -> str:
    """Reduce an arbitrary (possibly hostile) filename to a safe stored name."""
    base = os.path.basename(name or "").replace("\x00", "")
    base = _UNSAFE.sub("_", base).strip("._")
    return base[:128] or "evidence.bin"


def _load_fernet(key: Any) -> Any:
    try:
        from cryptography.fernet import Fernet
    except ImportError as exc:  # pragma: no cover - exercised only without the extra
        raise DependencyError(
            "encrypted evidence requires the 'cryptography' package; install roxlib[vault]"
        ) from exc
    if key is None:
        raise EvidenceError("encryption requires a key (generate one with EvidenceVault.new_key())")
    try:
        return Fernet(key)
    except (ValueError, TypeError) as exc:
        raise EvidenceError(f"invalid encryption key: {exc}") from exc


@dataclass
class EvidenceVault:
    """Evidence store bound to one engagement's working directory."""

    root: str
    engagement_id: str = ""
    operator: str = ""
    guard: Optional[Callable[[], None]] = None
    lock_path: str = ""  # shared engagement-level coordination lock (falls back to the index)
    _records: List[Evidence] = field(default_factory=list, repr=False)
    _pending: List["Callable[[Dict[str, Evidence]], str]"] = field(default_factory=list, repr=False)

    def _lock(self) -> str:
        return self.lock_path or str(self._index)

    def __post_init__(self) -> None:
        Path(self.root).mkdir(parents=True, exist_ok=True)
        (Path(self.root) / "blobs").mkdir(exist_ok=True)
        self._load()

    # -- key management ---------------------------------------------------
    @staticmethod
    def new_key() -> bytes:
        """Generate a fresh encryption key (requires the ``vault`` extra)."""
        try:
            from cryptography.fernet import Fernet
        except ImportError as exc:  # pragma: no cover
            raise DependencyError("install roxlib[vault] to use encryption") from exc
        return Fernet.generate_key()

    # -- persistence ------------------------------------------------------
    @property
    def _index(self) -> Path:
        return Path(self.root) / "index.jsonl"

    def _read_index(self) -> List[Evidence]:
        text = read_text_retry(self._index)
        if text is None:
            return []
        out: List[Evidence] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                out.append(Evidence.from_dict(json.loads(line)))
            except (json.JSONDecodeError, KeyError) as exc:
                raise EvidenceError(f"corrupt evidence index: {exc}") from exc
        return out

    def _load(self) -> None:
        self._records = self._read_index()

    def _insert(self, ev: Evidence) -> "Callable[[Dict[str, Evidence]], str]":
        def fn(disk: Dict[str, Evidence]) -> str:
            disk[ev.id] = ev
            return ev.id
        return fn

    def _rewrite(self) -> Optional[str]:
        """Apply the queued mutation(s) to the current on-disk index, under the
        lock, so a concurrent add/link by another session is never lost and reverse
        links stay consistent; an optional guard rejects a stale handle first."""
        affected: Optional[str] = None
        with file_lock(self._lock()):
            if self.guard is not None:
                self.guard()
            disk = {e.id: e for e in self._read_index()}
            for fn in self._pending:
                affected = fn(disk)
            merged = list(disk.values())
            tmp = self._index.with_suffix(".jsonl.tmp")
            with open(tmp, "w", encoding="utf-8") as fh:
                for ev in merged:
                    fh.write(json.dumps(ev.to_dict(), ensure_ascii=False) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            replace_retry(tmp, self._index)
            self._records = merged
            self._pending = []
        return affected

    def _apply(self, fn: "Callable[[Dict[str, Evidence]], str]") -> Evidence:
        self._pending = [fn]
        try:
            affected = self._rewrite()
        except BaseException:
            self._pending = []
            raise
        assert affected is not None
        return self.get(affected)

    def _committed(self, ev_id: str) -> Optional[bool]:
        """Best-effort: is ``ev_id`` present in the committed on-disk index?

        Acquires the shared lock (never nested — called only after ``_rewrite``
        has released it) and reads the current index. Returns ``True``/``False``,
        or ``None`` when the committed state cannot be determined reliably (lock
        unavailable, index unreadable). On ``None`` the caller must not destroy
        owned data — recovery is left to the operator. Deliberately swallows the
        probe's own failures so the caller's original exception propagates."""
        try:
            with file_lock(self._lock()):
                try:
                    return any(e.id == ev_id for e in self._read_index())
                except EvidenceError:
                    return None
        except (OSError, LockError):
            return None

    def _reusable_duplicate(self, probe: str) -> Optional[Evidence]:
        """Return an existing *plaintext* record with identical content whose
        stored blob still verifies, or ``None``.

        Deduplication must never hand back a candidate whose underlying bytes
        have since changed: a damaged or policy-incompatible match is skipped so
        the incoming bytes are stored fresh instead, and the damaged original is
        left untouched for investigation."""
        for r in self._records:
            if r.sha256 == probe and not r.encrypted and self.verify(r.id):
                return r
        return None

    # -- adding -----------------------------------------------------------
    def add(
        self,
        file: str,
        *,
        description: str = "",
        classification: str = DEFAULT_CLASSIFICATION,
        tags: Optional[List[str]] = None,
        content_type: Optional[str] = None,
        operator: Optional[str] = None,
        note: Optional[str] = None,
        finding_ids: Optional[List[str]] = None,
        retain_days: Optional[int] = None,
        encrypt: bool = False,
        key: Any = None,
    ) -> Evidence:
        """Add a file to the vault and return its :class:`Evidence` record."""
        src = Path(file)
        if not src.is_file():
            raise EvidenceError(f"not a file: {file}")
        if classification not in CLASSIFICATIONS:
            raise EvidenceError(
                f"unknown classification {classification!r}; expected one of {CLASSIFICATIONS}"
            )
        # Validate the engagement handle BEFORE any side effect, so a stale handle
        # (e.g. after the engagement was replaced) never copies a blob into the new
        # engagement. Re-validated again under the lock at commit.
        if self.guard is not None:
            self.guard()

        # Probe digest (also the dedup key). The authoritative digest/size below
        # are derived from the bytes actually stored, so a source that changes
        # between hashing and storage cannot desynchronise them.
        probe = sha256_file(src)

        self._load()  # reconcile with disk (another session may have added evidence)
        # Deduplicate only against a verified, policy-compatible candidate: an
        # explicit request to encrypt must not be satisfied by a plaintext blob,
        # and a matching record whose stored bytes have changed is never reused
        # (we store the incoming bytes fresh instead, below).
        existing = None if encrypt else self._reusable_duplicate(probe)
        ev_id = uuid.uuid4().hex

        if existing is not None:
            # Identical content already stored: share the blob, create no private
            # files. The record's digest/size come from the shared committed blob.
            ev = self._build_record(ev_id, src, existing.stored_path, existing.size,
                                    existing.sha256, description, operator, content_type,
                                    classification, tags, finding_ids, existing.id,
                                    existing.encrypted, retain_days, note)
            return self._apply(self._insert(ev))

        # This attempt owns exactly blobs/<ev_id>. Any failure before the index is
        # committed (copy, encryption, record build, or the atomic index write)
        # must remove only those files — never a shared or already-committed blob.
        # The commit point is the atomic index replace inside _apply/_rewrite.
        owned_dir = Path(self.root) / "blobs" / ev_id
        try:
            safe = _safe_name(src.name)
            rel_dir = Path("blobs") / ev_id
            owned_dir.mkdir(parents=True, exist_ok=True)
            if encrypt:
                fernet = _load_fernet(key)
                data = src.read_bytes()  # a single stable snapshot of the source
                rel = rel_dir / (safe + ".enc")
                (Path(self.root) / rel).write_bytes(fernet.encrypt(data))
                digest, size, encrypted = sha256_bytes(data), len(data), True
            else:
                rel = rel_dir / safe
                dst = Path(self.root) / rel
                with open(src, "rb") as rfh, open(dst, "wb") as wfh:
                    shutil.copyfileobj(rfh, wfh, length=1024 * 1024)
                digest, size, encrypted = sha256_file(dst), dst.stat().st_size, False
            stored_path = str(rel).replace(os.sep, "/")
            ev = self._build_record(ev_id, src, stored_path, size, digest, description,
                                    operator, content_type, classification, tags, finding_ids,
                                    None, encrypted, retain_days, note)
            return self._apply(self._insert(ev))
        except BaseException:
            # Only destroy our owned blob when we can confirm the commit never
            # landed. If the atomic index swap already completed (or we cannot
            # determine it), the bytes may now be referenced — preserve them and
            # propagate the failure rather than orphan a committed record. This
            # keeps the original pre-commit cleanup behaviour for genuine
            # pre-commit failures.
            if self._committed(ev_id) is False:
                with contextlib.suppress(OSError):
                    shutil.rmtree(owned_dir, ignore_errors=True)
            raise

    def _build_record(self, ev_id, src, stored_path, size, digest, description, operator,
                      content_type, classification, tags, finding_ids, duplicate_of,
                      encrypted, retain_days, note) -> Evidence:
        return Evidence(
            id=ev_id,
            engagement_id=self.engagement_id,
            description=description,
            original_filename=src.name,
            stored_path=stored_path,
            size=size,
            sha256=digest,
            acquired_at=_now_iso(),
            operator=operator or self.operator,
            content_type=content_type or mimetypes.guess_type(src.name)[0] or "application/octet-stream",
            classification=classification,
            tags=list(tags or []),
            finding_ids=list(finding_ids or []),
            duplicate_of=duplicate_of,
            encrypted=encrypted,
            retain_until=retain_until(retain_days) if retain_days else None,
            note=note,
        )

    # -- querying ---------------------------------------------------------
    def get(self, evidence_id: str) -> Evidence:
        exact = [r for r in self._records if r.id == evidence_id]
        if exact:
            return exact[0]
        prefix = [r for r in self._records if r.id.startswith(evidence_id)]
        if len(prefix) == 1:
            return prefix[0]
        if len(prefix) > 1:
            raise EvidenceError(f"ambiguous evidence id prefix {evidence_id!r} ({len(prefix)} matches)")
        raise EvidenceError(f"no such evidence: {evidence_id}")

    def list(self, *, classification: Optional[str] = None, tag: Optional[str] = None) -> List[Evidence]:
        out = list(self._records)
        if classification is not None:
            out = [r for r in out if r.classification == classification]
        if tag is not None:
            out = [r for r in out if tag in r.tags]
        return out

    def search(self, query: str) -> List[Evidence]:
        q = query.lower()
        return [
            r for r in self._records
            if q in r.description.lower()
            or q in r.original_filename.lower()
            or any(q in t.lower() for t in r.tags)
            or (r.note and q in r.note.lower())
        ]

    def expired(self, *, at: Optional[datetime] = None) -> List[Evidence]:
        return [r for r in self._records if is_expired(r.retain_until, at=at)]

    def __len__(self) -> int:
        return len(self._records)

    # -- integrity --------------------------------------------------------
    def verify(self, evidence_id: str, *, key: Any = None) -> bool:
        """Recompute the stored blob's hash and compare to the record."""
        ev = self.get(evidence_id)
        blob = Path(self.root) / ev.stored_path
        if not blob.is_file():
            return False
        if ev.encrypted:
            fernet = _load_fernet(key)
            try:
                plain = fernet.decrypt(blob.read_bytes())
            except Exception:  # noqa: BLE001 - any decrypt failure means not verified
                return False
            return sha256_bytes(plain) == ev.sha256
        return sha256_file(blob) == ev.sha256

    def verify_all(self, *, key: Any = None) -> Dict[str, bool]:
        return {r.id: self.verify(r.id, key=key) for r in self._records}

    # -- relationships ----------------------------------------------------
    def relate_finding(self, evidence_id: str, finding_id: str) -> Evidence:
        self._load()
        eid = self.get(evidence_id).id

        def fn(disk: Dict[str, Evidence]) -> str:
            base = disk.get(eid)
            if base is None:
                raise EvidenceError(f"no such evidence: {eid}")
            if finding_id not in base.finding_ids:
                disk[eid] = replace(base, finding_ids=base.finding_ids + [finding_id])
            return eid

        return self._apply(fn)

    # -- export -----------------------------------------------------------
    def export_file(self, evidence_id: str, dest: str, *, redact: bool = False, key: Any = None) -> str:
        """Copy one stored blob out to ``dest`` (decrypting if needed).

        With ``redact=True`` text content is passed through the redactor; binary
        content is copied unchanged.
        """
        from .redaction import redact_bytes

        ev = self.get(evidence_id)
        blob = Path(self.root) / ev.stored_path
        if not blob.is_file():
            raise EvidenceError(f"stored blob missing for {evidence_id}")
        if ev.encrypted:
            data = _load_fernet(key).decrypt(blob.read_bytes())
        else:
            data = blob.read_bytes()
        if redact:
            data = redact_bytes(data)
        out = Path(dest)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
        return str(out)

    def archive(self, dest_zip: str, *, include_blobs: bool = True) -> str:
        """Write a portable zip of the whole vault (metadata + blobs)."""
        from .export import build_archive

        return build_archive(Path(self.root), self._records, dest_zip, include_blobs=include_blobs)
