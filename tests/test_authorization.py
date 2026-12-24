from datetime import datetime, time, timedelta, timezone

import pytest

from veroxlib.authorization import Authorization, TestingWindow
from veroxlib.exceptions import ScopeError


def test_assets_and_exclusions():
    a = Authorization.create(assets=["*.example.com"], exclusions=["vpn.example.com"])
    assert a.allows("api.example.com")
    assert not a.allows("vpn.example.com")      # exclusion overrides asset
    assert not a.allows("evil.com")
    a.check("api.example.com")                  # no raise
    with pytest.raises(ScopeError):
        a.check("vpn.example.com")


def test_expiry_blocks():
    past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    a = Authorization.create(assets=["example.com"], expires=past)
    assert not a.is_active()
    assert not a.allows("example.com")
    with pytest.raises(ScopeError):
        a.check("example.com")
    assert "expired" in (a.reason("example.com") or "")


def test_not_started_blocks():
    future = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    a = Authorization.create(assets=["example.com"], starts=future)
    assert not a.allows("example.com")
    assert "not started" in (a.reason("example.com") or "")


def test_emergency_stop_and_resume():
    a = Authorization.create(assets=["example.com"])
    assert a.allows("example.com")
    a.emergency_stop(reason="incident", actor="abdullah")
    assert not a.allows("example.com")
    with pytest.raises(ScopeError):
        a.check("example.com")
    a.resume(actor="abdullah")
    assert a.allows("example.com")
    actions = [h.action for h in a.history]
    assert "emergency_stop" in actions and "resume" in actions


def test_change_history_recorded():
    a = Authorization.create(assets=["example.com"])
    a.add_asset("new.example.com", actor="abdullah")
    a.add_exclusion("secret.example.com", actor="abdullah")
    assert a.allows("new.example.com")
    assert not a.allows("secret.example.com")
    assert [h.action for h in a.history] == ["add_asset", "add_exclusion"]
    assert all(h.actor == "abdullah" for h in a.history)


def test_testing_window_overnight():
    w = TestingWindow.parse("Mon-Fri 18:00-06:00")
    assert w is not None
    assert w.days == [0, 1, 2, 3, 4]
    assert w.start == time(18, 0)
    wed_eve = datetime(2026, 12, 30, 20, 0, tzinfo=timezone.utc)
    assert wed_eve.weekday() == 2  # sanity: Wednesday
    assert w.contains(wed_eve) is True
    assert w.contains(datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)) is False
    # Friday-night spillover into Saturday morning is covered
    sat_morning = datetime(2027, 1, 2, 3, 0, tzinfo=timezone.utc)
    assert sat_morning.weekday() == 5  # Saturday
    assert w.contains(sat_morning) is True


def test_window_blocks_outside_hours():
    a = Authorization.create(assets=["example.com"], windows=["Mon-Fri 18:00-06:00"])
    noon_wed = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
    assert not a.allows("example.com", at=noon_wed)
    assert "testing window" in (a.reason("example.com", at=noon_wed) or "")


def test_roundtrip_serialization():
    a = Authorization.create(assets=["*.example.com"], exclusions=["vpn.example.com"], authorization_ref="auth.pdf")
    a.emergency_stop(reason="x")
    d = a.to_dict()
    b = Authorization.from_dict(d)
    assert b.emergency_stopped is True
    assert b.authorization_ref == "auth.pdf"
    assert not b.allows("api.example.com")  # still stopped
    b.resume()
    assert b.allows("api.example.com") and not b.allows("vpn.example.com")
