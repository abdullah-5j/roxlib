import pytest

from veroxlib.exceptions import ScopeError
from veroxlib.scope import Scope, get_active, use_scope


def test_empty_permissive_and_wildcard():
    assert Scope().allows("anything.com")
    s = Scope.from_entries(["*.example.com", "10.0.0.0/8"])
    assert s.allows("api.example.com")
    assert s.allows("10.1.2.3")
    assert not s.allows("evil.com")


def test_check_and_context():
    s = Scope.from_entries(["example.com"])
    with pytest.raises(ScopeError):
        s.check("evil.com")
    with use_scope(["example.com"]) as scope:
        assert get_active() is scope
    assert get_active() is None
