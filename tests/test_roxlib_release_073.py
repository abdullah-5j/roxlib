"""Additional offline release checks for Roxlib 0.7.2.

Run with pytest against an installed wheel. All data is synthetic and local.
The last two cases interleave real writes deterministically at the existing
_rewrite boundary. Adapt this harness if that internal interface changes.
"""

from pathlib import Path

import pytest

from roxlib import Authorization, Engagement
from roxlib.exceptions import RoxError

HOST = "fixture.invalid"


@pytest.fixture
def project(tmp_path):
    return Engagement.create("A", scope=[HOST], workdir=str(tmp_path / "A"))


@pytest.mark.parametrize("method", ["save", "close"])
def test_stale_session_preserves_emergency_stop(project, method):
    older = Engagement.load(project.workdir)
    project.emergency_stop(reason="QA pause")
    try:
        getattr(older, method)()
    except RoxError:
        pass  # refusing a stale update is acceptable
    current = Engagement.load(project.workdir)
    assert current.authorization.emergency_stopped
    assert not current.allows(HOST)


def test_unmanaged_directory_with_existing_records(project):
    project.add_finding("A private record")
    path = Path(project.workdir)
    (path / "engagement.json").rename(path / "engagement.backup")
    try:
        other = Engagement.create("B", scope=[HOST], workdir=str(path))
    except RoxError:
        return
    assert not other.findings.list(), "A second client inherited an unrelated record"


@pytest.mark.parametrize("defect", ["empty_scope", "bad_expiry"])
def test_strict_policy_validation_on_reload(defect):
    policy = Authorization.create(assets=[HOST], strict=True).to_dict()
    if defect == "empty_scope":
        policy["assets"] = []
    else:
        policy["expires_at"] = "broken-date"
    try:
        loaded = Authorization.from_dict(policy)
    except RoxError:
        return
    assert not loaded.allows(HOST)


@pytest.mark.parametrize("kind", ["cleanup", "findings"])
def test_overlapping_updates_do_not_lose_records(project, kind, monkeypatch):
    # Session B completes after A has read its snapshot but before A persists it.
    other = Engagement.load(project.workdir)
    first = getattr(project, kind)
    second = getattr(other, kind)
    method = "register" if kind == "cleanup" else "add"
    original = first._rewrite
    completed = []

    def interleaved_write():
        if not completed:
            getattr(second, method)("B")
            completed.append("B")
        return original()

    monkeypatch.setattr(first, "_rewrite", interleaved_write)
    try:
        getattr(first, method)("A")
    except RoxError:
        pass
    else:
        completed.append("A")
    assert "B" in completed, "The scheduling hook did not run"
    current = getattr(Engagement.load(project.workdir), kind).list()
    field = "description" if kind == "cleanup" else "title"
    assert {getattr(item, field) for item in current} == set(completed)
