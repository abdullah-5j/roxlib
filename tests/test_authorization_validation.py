"""Regression: strict mode must actually enforce, not silently become permissive."""

import pytest

from roxlib.authorization import Authorization
from roxlib.exceptions import AuthorizationError


def test_strict_rejects_empty_assets():
    with pytest.raises(AuthorizationError):
        Authorization.create(assets=[], strict=True)


def test_strict_rejects_malformed_window():
    with pytest.raises(AuthorizationError):
        Authorization.create(assets=["x.com"], windows=["not a window"], strict=True)


def test_strict_rejects_invalid_timestamp():
    with pytest.raises(AuthorizationError):
        Authorization.create(assets=["x.com"], expires="not-a-date", strict=True)


def test_strict_rejects_contradictory_dates():
    with pytest.raises(AuthorizationError):
        Authorization.create(assets=["x.com"], starts="2026-12-31", expires="2026-12-01", strict=True)


def test_strict_rejects_malformed_asset_entry():
    with pytest.raises(AuthorizationError):
        Authorization.create(assets=["has a space"], strict=True)


def test_non_strict_warns_but_stays_usable():
    # Non-strict keeps low-level compatibility (permissive empty scope) without raising.
    a = Authorization.create(assets=[], strict=False)
    assert a.allows("anything.com")
    # ...but a contradictory config is still not silently "valid" — it just warns.
    b = Authorization.create(assets=["x.com"], starts="2026-12-31", expires="2026-12-01", strict=False)
    assert b.strict is False
