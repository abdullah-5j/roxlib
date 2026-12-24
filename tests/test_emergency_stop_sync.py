"""Emergency-stop is authoritative on disk: other sessions observe it."""

import pytest

from roxlib import Engagement
from roxlib.exceptions import ScopeError


def test_stop_in_one_session_blocks_another(tmp_path):
    wd = str(tmp_path / "eng")
    a = Engagement.create("X", scope=["x.com"], operator="op1", workdir=wd)
    b = Engagement.load(wd)
    assert b.allows("x.com")

    a.emergency_stop(reason="client paused")      # persisted to disk
    assert not b.allows("x.com")                  # b re-reads disk at decision time
    with pytest.raises(ScopeError):
        b.authorize("x.com")

    a.resume()
    assert b.allows("x.com")


def test_stop_metadata_recorded(tmp_path):
    wd = str(tmp_path / "eng")
    a = Engagement.create("X", scope=["x.com"], operator="op1", workdir=wd)
    a.emergency_stop(reason="incident")
    b = Engagement.load(wd)
    assert b.authorization.emergency_stopped
    assert b.authorization.stop_reason == "incident"
    assert b.authorization.stopped_by == "op1" and b.authorization.stopped_at


def test_missing_state_never_yields_authorization_success(tmp_path):
    # If the manifest is removed, a reload cannot silently grant access that the
    # persisted (stopped) state denied — the in-memory stop remains in force.
    wd = str(tmp_path / "eng")
    a = Engagement.create("X", scope=["x.com"], operator="op1", workdir=wd)
    a.emergency_stop(reason="x")
    (tmp_path / "eng" / "engagement.json").unlink()
    assert not a.allows("x.com")
