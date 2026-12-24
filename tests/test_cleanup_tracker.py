"""Cleanup tracker: lifecycle, closure gating, persistence."""

import pytest

from roxlib.cleanup import CleanupStatus, CleanupTracker
from roxlib.exceptions import CleanupError


def _tr(tmp_path):
    return CleanupTracker(path=str(tmp_path / "cleanup.jsonl"), engagement_id="E1")


def test_register_defaults_to_pending_and_mandatory(tmp_path):
    tr = _tr(tmp_path)
    it = tr.register("remove test account", change_type="account", target="svc-test", owner="abdullah")
    assert it.status == CleanupStatus.PENDING.value
    assert it.mandatory is True and it.is_outstanding() is True
    assert tr.closure_blocked() is True


def test_register_validation(tmp_path):
    tr = _tr(tmp_path)
    with pytest.raises(CleanupError):
        tr.register("")                                   # no description
    with pytest.raises(CleanupError):
        tr.register("x", change_type="nonsense")          # bad change type


def test_restore_then_verify_flow(tmp_path):
    tr = _tr(tmp_path)
    it = tr.register("drop dropper.exe", change_type="file")
    with pytest.raises(CleanupError):
        tr.verify(it.id)                                  # cannot verify a non-restored item
    tr.restore(it.id, by="op1")
    assert tr.get(it.id).status == CleanupStatus.RESTORED.value
    assert tr.closure_blocked() is False                  # restored + no verify required = closed
    tr.verify(it.id, by="op2")
    assert tr.get(it.id).status == CleanupStatus.VERIFIED.value


def test_verify_required_stays_outstanding_until_verified(tmp_path):
    tr = _tr(tmp_path)
    it = tr.register("revert GPO", change_type="config", verify_required=True)
    tr.restore(it.id)
    assert tr.get(it.id).requires_verification() is True
    assert tr.closure_blocked() is True                   # restored but still needs verification
    tr.verify(it.id)
    assert tr.closure_blocked() is False


def test_optional_item_never_blocks_closure(tmp_path):
    tr = _tr(tmp_path)
    tr.register("tidy scratch notes", mandatory=False)
    assert tr.closure_blocked() is False


def test_waive_requires_reason_and_clears_block(tmp_path):
    tr = _tr(tmp_path)
    it = tr.register("left monitoring agent (client keeps)", change_type="service")
    with pytest.raises(CleanupError):
        tr.waive(it.id, reason="")
    tr.waive(it.id, reason="client accepted residual", by="lead")
    assert tr.get(it.id).status == CleanupStatus.WAIVED.value
    assert tr.closure_blocked() is False


def test_cannot_restore_a_waived_item(tmp_path):
    tr = _tr(tmp_path)
    it = tr.register("x", change_type="file")
    tr.waive(it.id, reason="accepted")
    with pytest.raises(CleanupError):
        tr.restore(it.id)


def test_summary_and_format(tmp_path):
    tr = _tr(tmp_path)
    a = tr.register("a", change_type="file")
    tr.register("b", change_type="file")
    tr.restore(a.id)
    s = tr.summary()
    assert s["registered"] == 2 and s["restored"] == 1 and s["pending"] == 1
    assert s["closure"] == "BLOCKED"                      # b still pending
    assert "BLOCKED" in tr.format_summary()


def test_persistence_round_trip(tmp_path):
    tr = _tr(tmp_path)
    it = tr.register("persist me", change_type="registry", verify_required=True)
    tr.restore(it.id, by="op1")
    reopened = CleanupTracker(path=str(tmp_path / "cleanup.jsonl"), engagement_id="E1")
    got = reopened.get(it.id)
    assert got.status == CleanupStatus.RESTORED.value and got.restored_by == "op1"
    assert got.verify_required is True and reopened.closure_blocked() is True


def test_lookup_by_unique_id_prefix(tmp_path):
    tr = _tr(tmp_path)
    it = tr.register("x", change_type="file")
    assert tr.get(it.id[:12]).id == it.id          # short (printed) prefix resolves
    tr.restore(it.id[:8])                           # transitions accept a prefix too
    assert tr.get(it.id).status == CleanupStatus.RESTORED.value


def test_on_event_callback_fires(tmp_path):
    events = []
    tr = CleanupTracker(path=str(tmp_path / "c.jsonl"), on_event=lambda a, n: events.append(a))
    it = tr.register("x", change_type="file")
    tr.restore(it.id)
    tr.verify(it.id)
    assert events == ["cleanup_registered", "cleanup_restored", "cleanup_verified"]
