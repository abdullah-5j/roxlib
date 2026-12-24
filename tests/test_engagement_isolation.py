"""Engagement isolation: unique ids, no init-over-existing, atomic manifest."""

import json

import pytest

from roxlib import Engagement
from roxlib.exceptions import EngagementError


def test_unique_engagement_ids_and_independent_sessions(tmp_path):
    e1 = Engagement.create("A", scope=["a.com"], workdir=str(tmp_path / "a"))
    e2 = Engagement.create("B", scope=["b.com"], workdir=str(tmp_path / "b"))
    assert e1.engagement_id != e2.engagement_id
    assert e1.run_id != e2.run_id                 # independent session ids
    # a reopened engagement keeps its id but gets a fresh session id
    e1b = Engagement.load(str(tmp_path / "a"))
    assert e1b.engagement_id == e1.engagement_id and e1b.run_id != e1.run_id


def test_refuse_init_over_existing(tmp_path):
    Engagement.create("A", scope=["a.com"], workdir=str(tmp_path / "a"))
    with pytest.raises(EngagementError):
        Engagement.create("A", scope=["a.com"], workdir=str(tmp_path / "a"))
    # explicit overwrite is allowed
    Engagement.create("A2", scope=["a.com"], workdir=str(tmp_path / "a"), overwrite=True)


def test_records_carry_engagement_id_and_mixing_is_flagged(tmp_path):
    e1 = Engagement.create("A", scope=["a.com"], workdir=str(tmp_path / "a"))
    e1.forecast("T1003.001")
    rec = e1.ledger.entries()[0]
    assert rec.engagement_id == e1.engagement_id and rec.run_id == e1.run_id
    # a ledger opened under a different engagement id flags the mixed record
    from roxlib.ledger import LedgerState, OperationLedger
    other = OperationLedger(str(tmp_path / "a" / "operations.jsonl"), engagement_id="different")
    assert other.verify_detailed().state is LedgerState.INCONSISTENT


def test_atomic_save_leaves_valid_manifest(tmp_path):
    eng = Engagement.create("A", scope=["a.com"], workdir=str(tmp_path / "a"))
    eng.record_operation("op")
    data = json.loads((tmp_path / "a" / "engagement.json").read_text(encoding="utf-8"))
    assert data["manifest_schema"] == 1 and data["engagement_id"] == eng.engagement_id
    assert not (tmp_path / "a" / "engagement.json.tmp").exists()   # temp swapped away


def test_corrupt_manifest_raises(tmp_path):
    wd = tmp_path / "a"
    wd.mkdir()
    (wd / "engagement.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(EngagementError):
        Engagement.load(str(wd))
