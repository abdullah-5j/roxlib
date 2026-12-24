import json

import pytest

from veroxlib import Engagement
from veroxlib.exceptions import ScopeError, VeroxError


def _eng(tmp_path, **kw):
    return Engagement.create(
        "Project Phoenix", client="Example Corp", operator="abdullah",
        scope=["*.example.com"], exclusions=["vpn.example.com"],
        workdir=str(tmp_path / "phoenix"), **kw,
    )


def test_create_writes_manifest(tmp_path):
    _eng(tmp_path)
    assert (tmp_path / "phoenix" / "engagement.json").exists()
    d = json.loads((tmp_path / "phoenix" / "engagement.json").read_text(encoding="utf-8"))
    assert d["name"] == "Project Phoenix" and d["operator"] == "abdullah"


def test_authorize_enforces_scope(tmp_path):
    eng = _eng(tmp_path)
    eng.authorize("api.example.com")              # in scope, no raise
    with pytest.raises(ScopeError):
        eng.authorize("vpn.example.com")          # excluded
    with pytest.raises(ScopeError):
        eng.authorize("evil.com")                 # out of scope


def test_forecast_records_to_ledger(tmp_path):
    eng = _eng(tmp_path)
    fc = eng.forecast("T1003.001")
    assert fc.level in {"high", "critical", "medium", "low", "info"}
    assert len(eng.ledger.entries()) == 1
    assert eng.verify() is True
    # a second op appends and keeps the chain
    eng.record_operation("ran recon", target="api.example.com")
    assert len(eng.ledger.entries()) == 2
    assert eng.verify() is True


def test_record_operation_out_of_scope_blocked(tmp_path):
    eng = _eng(tmp_path)
    with pytest.raises(ScopeError):
        eng.record_operation("touch excluded host", target="vpn.example.com")


def test_emergency_stop_blocks_then_resume(tmp_path):
    eng = _eng(tmp_path)
    eng.emergency_stop(reason="client paused")
    with pytest.raises(ScopeError):
        eng.authorize("api.example.com")
    eng.resume()
    eng.authorize("api.example.com")              # allowed again


def test_load_roundtrip_and_ledger_persists(tmp_path):
    eng = _eng(tmp_path)
    eng.forecast("T1070.001")
    reopened = Engagement.load(str(tmp_path / "phoenix"))
    assert reopened.name == "Project Phoenix"
    assert reopened.allows("api.example.com") and not reopened.allows("vpn.example.com")
    assert len(reopened.ledger.entries()) == 1   # ledger carried over
    assert reopened.verify() is True


def test_summary_and_missing_load(tmp_path):
    eng = _eng(tmp_path)
    eng.forecast("T1003.001")
    s = eng.summary()
    assert s["operations"] == 1 and s["ledger_intact"] is True
    assert s["exclusions"] == 1
    with pytest.raises(VeroxError):
        Engagement.load(str(tmp_path / "does-not-exist"))
