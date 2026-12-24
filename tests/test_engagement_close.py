"""Engagement closure is gated on cleanup, and cleanup is logged to the ledger."""

import pytest

from roxlib import Engagement
from roxlib.exceptions import EngagementError


def test_close_blocked_until_cleanup_resolved(tmp_path):
    wd = str(tmp_path / "eng")
    eng = Engagement.create("X", scope=["x.com"], operator="op1", workdir=wd)
    item = eng.register_cleanup("remove svc-test account", change_type="account", target="svc-test")
    assert item.owner == "op1"                            # defaulted to operator

    with pytest.raises(EngagementError):
        eng.close()                                       # mandatory item outstanding
    assert eng.closed_at is None

    eng.cleanup.restore(item.id, by="op1")
    eng.close()                                           # now clear
    assert eng.closed_at is not None
    assert eng.verify() is True                           # ledger still intact


def test_force_close_requires_reason_and_is_distinct(tmp_path):
    wd = str(tmp_path / "eng")
    eng = Engagement.create("X", scope=["x.com"], operator="op1", workdir=wd)
    eng.register_cleanup("left agent running", change_type="service")

    with pytest.raises(EngagementError):
        eng.close(force=True)                             # force needs a reason
    eng.close(force=True, reason="client accepted residual agent")
    assert eng.closed_at is not None
    actions = [e.action for e in eng.ledger.entries()]
    assert "engagement_closed_with_exceptions" in actions
    assert "engagement_closed" not in actions


def test_cleanup_transitions_are_logged_to_ledger(tmp_path):
    wd = str(tmp_path / "eng")
    eng = Engagement.create("X", scope=["x.com"], operator="op1", workdir=wd)
    item = eng.register_cleanup("revert config", change_type="config", verify_required=True)
    eng.cleanup.restore(item.id)
    eng.cleanup.verify(item.id)
    actions = [e.action for e in eng.ledger.entries()]
    for expected in ("cleanup_registered", "cleanup_restored", "cleanup_verified"):
        assert expected in actions
    assert eng.verify() is True


def test_summary_reports_closure_state(tmp_path):
    wd = str(tmp_path / "eng")
    eng = Engagement.create("X", scope=["x.com"], operator="op1", workdir=wd)
    eng.register_cleanup("drop file", change_type="file")
    s = eng.summary()
    assert s["cleanup"]["closure"] == "BLOCKED" and s["closed_at"] is None


def test_closed_at_persists_across_reopen(tmp_path):
    wd = str(tmp_path / "eng")
    eng = Engagement.create("X", scope=["x.com"], operator="op1", workdir=wd)
    eng.close()                                           # no cleanup -> clears immediately
    assert Engagement.load(wd).closed_at == eng.closed_at
