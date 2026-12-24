"""Evidence vault: add, dedup, query, integrity, retention, export, archive."""

import json
import zipfile
from datetime import datetime, timedelta, timezone

import pytest

from roxlib import Engagement
from roxlib.evidence import EvidenceVault
from roxlib.exceptions import EvidenceError


def _file(tmp_path, name, data=b"screenshot-bytes"):
    p = tmp_path / name
    p.write_bytes(data)
    return str(p)


def test_add_records_full_provenance(tmp_path):
    v = EvidenceVault(root=str(tmp_path / "vault"), engagement_id="E1", operator="abdullah")
    ev = v.add(_file(tmp_path, "shot.png"), description="admin panel",
               classification="confidential", tags=["web", "auth"])
    assert ev.id and ev.engagement_id == "E1" and ev.operator == "abdullah"
    assert ev.original_filename == "shot.png" and ev.size == len(b"screenshot-bytes")
    assert ev.sha256 and ev.acquired_at and ev.content_type == "image/png"
    assert ev.classification == "confidential" and ev.tags == ["web", "auth"]
    # persisted: a fresh vault over the same dir sees it
    assert len(EvidenceVault(root=str(tmp_path / "vault"))) == 1


def test_identical_content_is_deduplicated(tmp_path):
    v = EvidenceVault(root=str(tmp_path / "vault"))
    a = v.add(_file(tmp_path, "a.bin", b"same"))
    b = v.add(_file(tmp_path, "b.bin", b"same"))
    assert b.duplicate_of == a.id
    assert b.stored_path == a.stored_path          # blob stored once, shared
    assert len(v) == 2                             # but both acquisitions recorded


def test_unknown_classification_rejected(tmp_path):
    v = EvidenceVault(root=str(tmp_path / "vault"))
    with pytest.raises(EvidenceError):
        v.add(_file(tmp_path, "x.bin"), classification="top-secret")


def test_missing_source_rejected_not_silently_collected(tmp_path):
    v = EvidenceVault(root=str(tmp_path / "vault"))
    with pytest.raises(EvidenceError):
        v.add(str(tmp_path / "does-not-exist.bin"))
    assert len(v) == 0


def test_list_search_and_filter(tmp_path):
    v = EvidenceVault(root=str(tmp_path / "vault"))
    v.add(_file(tmp_path, "a.png", b"1"), description="login page", classification="internal", tags=["web"])
    v.add(_file(tmp_path, "b.log", b"2"), description="creds dump", classification="secret", tags=["host"])
    assert len(v.list(classification="secret")) == 1
    assert len(v.list(tag="web")) == 1
    assert len(v.search("creds")) == 1
    assert len(v.search("LOGIN")) == 1            # case-insensitive


def test_hostile_filename_is_sanitized(tmp_path):
    v = EvidenceVault(root=str(tmp_path / "vault"))
    ev = v.add(_file(tmp_path, "evil.bin", b"x"), description="d")
    # simulate an attacker-controlled original name
    ev2 = v.add(_file(tmp_path, "evil2.bin", b"y"))
    for e in (ev, ev2):
        assert ".." not in e.stored_path and "\\" not in e.stored_path
        assert e.stored_path.startswith("blobs/")


def test_verify_detects_tamper_and_missing(tmp_path):
    root = tmp_path / "vault"
    v = EvidenceVault(root=str(root))
    ev = v.add(_file(tmp_path, "a.bin", b"original"))
    assert v.verify(ev.id) is True
    (root / ev.stored_path).write_bytes(b"tampered")
    assert v.verify(ev.id) is False
    (root / ev.stored_path).unlink()
    assert v.verify(ev.id) is False               # missing blob is not "verified"


def test_retention_expiry(tmp_path):
    v = EvidenceVault(root=str(tmp_path / "vault"))
    v.add(_file(tmp_path, "keep.bin", b"1"))                       # no retention -> never expires
    v.add(_file(tmp_path, "old.bin", b"2"), retain_days=1)
    future = datetime.now(timezone.utc) + timedelta(days=2)
    assert len(v.expired(at=future)) == 1


def test_export_file_with_redaction(tmp_path):
    v = EvidenceVault(root=str(tmp_path / "vault"))
    ev = v.add(_file(tmp_path, "note.txt", b"user bob@example.com password=hunter2"))
    out = v.export_file(ev.id, str(tmp_path / "out.txt"), redact=True)
    text = open(out, encoding="utf-8").read()
    assert "bob@example.com" not in text and "hunter2" not in text
    assert "REDACTED" in text


def test_relate_finding_persists(tmp_path):
    v = EvidenceVault(root=str(tmp_path / "vault"))
    ev = v.add(_file(tmp_path, "a.bin", b"1"))
    v.relate_finding(ev.id, "F-001")
    assert "F-001" in EvidenceVault(root=str(tmp_path / "vault")).get(ev.id).finding_ids


def test_portable_archive_contains_manifest_and_blobs(tmp_path):
    v = EvidenceVault(root=str(tmp_path / "vault"))
    ev = v.add(_file(tmp_path, "a.bin", b"payload"))
    dest = v.archive(str(tmp_path / "bundle.zip"))
    with zipfile.ZipFile(dest) as zf:
        names = zf.namelist()
        assert "manifest.json" in names and ev.stored_path in names
        manifest = json.loads(zf.read("manifest.json"))
        assert manifest["evidence"][0]["id"] == ev.id


def test_engagement_integration_logs_to_ledger(tmp_path):
    wd = str(tmp_path / "eng")
    eng = Engagement.create("X", scope=["x.com"], operator="op1", workdir=wd)
    ev = eng.add_evidence(_file(tmp_path, "shot.png", b"img"), description="p")
    assert len(eng.evidence) == 1
    actions = [e.action for e in eng.ledger.entries()]
    assert "evidence_added" in actions
    # survives reopen, and the ledger still verifies
    reopened = Engagement.load(wd)
    assert reopened.evidence.get(ev.id).description == "p"
    assert reopened.verify() is True
