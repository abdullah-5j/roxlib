"""Timezone/boundary correctness for authorization dates and testing windows."""

from datetime import datetime, time, timezone

from roxlib.authorization import Authorization, TestingWindow


def test_naive_datetimes_are_treated_as_utc():
    a = Authorization.create(assets=["x.com"], expires="2026-12-31T00:00:00")  # naive
    assert a.expires_at is not None and a.expires_at.tzinfo is timezone.utc


def test_expiry_boundary_is_inclusive_until_moment():
    exp = datetime(2026, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
    a = Authorization.create(assets=["x.com"], expires=exp.isoformat())
    assert a.is_active(at=exp)                                   # exactly at expiry: still active
    assert not a.is_active(at=datetime(2027, 1, 1, 0, 0, tzinfo=timezone.utc))


def test_start_boundary():
    start = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
    a = Authorization.create(assets=["x.com"], starts=start.isoformat())
    assert not a.is_active(at=datetime(2026, 11, 30, 23, 59, tzinfo=timezone.utc))
    assert a.is_active(at=start)


def test_window_overnight_and_weekday_transition():
    w = TestingWindow.parse("Mon-Fri 18:00-06:00")
    assert w.contains(datetime(2026, 12, 30, 23, 0, tzinfo=timezone.utc))      # Wed 23:00 in
    assert w.contains(datetime(2026, 12, 31, 5, 0, tzinfo=timezone.utc))       # Thu 05:00 (overnight) in
    assert not w.contains(datetime(2026, 12, 30, 7, 0, tzinfo=timezone.utc))   # Wed 07:00 out
    # Saturday morning covered as Friday-night spillover; Saturday evening not.
    assert w.contains(datetime(2027, 1, 2, 3, 0, tzinfo=timezone.utc))         # Sat 03:00 in
    assert not w.contains(datetime(2027, 1, 2, 20, 0, tzinfo=timezone.utc))    # Sat 20:00 out


def test_deterministic_clock_via_at_param():
    a = Authorization.create(assets=["x.com"], windows=["Mon-Fri 09:00-17:00"])
    work = datetime(2026, 12, 30, 10, 0, tzinfo=timezone.utc)   # Wed 10:00
    off = datetime(2026, 12, 30, 20, 0, tzinfo=timezone.utc)
    assert a.allows("x.com", at=work)
    assert not a.allows("x.com", at=off)


def test_24_00_end_of_day():
    w = TestingWindow.parse("Sat 00:00-24:00")
    assert w.end == time(23, 59, 59)
