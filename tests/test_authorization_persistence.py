"""Regression: authorization must round-trip losslessly (windows were dropped)."""

import pytest

from roxlib.authorization import SCHEMA_VERSION, Authorization
from roxlib.exceptions import AuthorizationError


def test_full_roundtrip_preserves_every_field():
    a = Authorization.create(
        assets=["*.example.com", "10.0.0.0/8"],
        exclusions=["vpn.example.com"],
        starts="2026-12-01T00:00:00+00:00",
        expires="2026-12-31T23:59:59+00:00",
        windows=["Mon-Fri 18:00-06:00", "Sat 00:00-12:00"],
        authorization_ref="auth.pdf",
    )
    a.emergency_stop(reason="paused", actor="abdullah")
    b = Authorization.from_dict(a.to_dict())

    assert len(b.windows) == 2                      # regression: windows survived
    assert b.authorization_ref == "auth.pdf"
    assert b.starts_at == a.starts_at and b.expires_at == a.expires_at
    assert b.emergency_stopped and b.stop_reason == "paused" and b.stopped_by == "abdullah"
    assert b.to_dict()["schema_version"] == SCHEMA_VERSION


def test_decisions_identical_before_and_after_save():
    a = Authorization.create(assets=["*.example.com"], exclusions=["vpn.example.com"],
                             windows=["Mon-Fri 18:00-06:00"])
    b = Authorization.from_dict(a.to_dict())
    from datetime import datetime, timezone
    inside = datetime(2026, 12, 30, 20, 0, tzinfo=timezone.utc)   # Wed evening
    outside = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)  # Wed noon
    for target in ("api.example.com", "vpn.example.com", "evil.com"):
        assert a.allows(target, at=inside) == b.allows(target, at=inside)
        assert a.allows(target, at=outside) == b.allows(target, at=outside)


def test_legacy_string_window_migrates():
    legacy = {"assets": ["x.com"], "windows": ["Mon-Fri 18:00-06:00"]}  # old string form, no schema_version
    a = Authorization.from_dict(legacy)
    assert len(a.windows) == 1


def test_newer_schema_is_rejected():
    with pytest.raises(AuthorizationError):
        Authorization.from_dict({"schema_version": SCHEMA_VERSION + 1, "assets": ["x.com"]})
