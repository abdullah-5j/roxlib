"""Offline checks for roxlib 0.7.5. Use pytest with an installed wheel.

All data is synthetic and confined to tmp_path. Two tests schedule a second
session at _rewrite. One injects a single pre-commit error at replace_retry.
For a new backend adapt scheduling and fault injection to equivalent points.
Keep the public outcomes and exercise real persistence after reload.
"""

from pathlib import Path

import pytest

from roxlib import Engagement
from roxlib.exceptions import RoxError


@pytest.fixture
def project(tmp_path):
    return Engagement.create("A", workdir=str(tmp_path / "qa"), scope=["demo.invalid"])


def _replace_or_check_refusal(project):
    try:
        second = Engagement.create(
            "B", workdir=project.workdir, scope=["other.invalid"], overwrite=True
        )
    except RoxError:
        assert Engagement.load(project.workdir).engagement_id == project.engagement_id
        return None
    assert second.engagement_id != project.engagement_id
    return second


def test_old_session_cannot_add_metadata_to_replacement(project):
    second = _replace_or_check_refusal(project)
    if second is None:
        return
    project.metadata["ticket"] = "A-only"
    try:
        project.save()
    except RoxError:
        pass
    saved = Engagement.load(second.workdir)
    assert saved.engagement_id == second.engagement_id
    assert "ticket" not in saved.metadata


def test_old_vault_writes_no_blob_after_replacement(project, tmp_path):
    vault = project.evidence
    sample = tmp_path / "sample.txt"
    sample.write_text("synthetic A-only fixture", encoding="utf-8")
    second = _replace_or_check_refusal(project)
    if second is None:
        return
    root = Path(second.workdir) / "evidence" / "blobs"
    before = {p.relative_to(root) for p in root.rglob("*") if p.is_file()}
    with pytest.raises(RoxError):
        vault.add(str(sample))
    assert Engagement.load(second.workdir).evidence.list() == []
    after = {p.relative_to(root) for p in root.rglob("*") if p.is_file()}
    assert after == before, "Rejected add left a blob in the replacement engagement"


def test_failed_write_is_not_replayed_by_next_call(project, monkeypatch):
    import roxlib.findings.store as backend

    def fail_before_replace(*args, **kwargs):
        raise OSError("synthetic pre-commit failure")

    with monkeypatch.context() as m:
        m.setattr(backend, "replace_retry", fail_before_replace)
        with pytest.raises((OSError, RoxError)):
            project.add_finding("Failed")
    assert Engagement.load(project.workdir).findings.list() == []
    project.add_finding("Accepted")
    saved = Engagement.load(project.workdir)
    assert saved.verify_detailed().records == 1
    assert [r.title for r in saved.findings.list()] == ["Accepted"]


def _overlap(monkeypatch, store, other_update):
    original = store._rewrite

    def interleave():
        monkeypatch.setattr(store, "_rewrite", original)
        other_update()
        return original()

    monkeypatch.setattr(store, "_rewrite", interleave)


def test_first_insert_deduplicates_when_two_sessions_start_empty(project, monkeypatch):
    other = Engagement.load(project.workdir)
    _overlap(monkeypatch, project.findings, lambda: other.add_finding("Shared"))
    result = project.add_finding("Shared")
    saved = Engagement.load(project.workdir)
    assert saved.verify_detailed().records == 2
    rows = saved.findings.list()
    assert len(rows) == 1
    assert rows[0].occurrences == 2
    assert rows[0].id == result.id


def test_restore_rechecks_waiver_at_commit(project, monkeypatch):
    row = project.register_cleanup("QA item")
    other = Engagement.load(project.workdir)
    _overlap(monkeypatch, project.cleanup, lambda: other.cleanup.waive(row.id, reason="QA"))
    try:
        project.cleanup.restore(row.id)
    except RoxError:
        pass
    saved = Engagement.load(project.workdir).cleanup.get(row.id)
    assert saved.waived_reason == "QA"
    assert saved.status == "waived"


def test_nested_metadata_survives_in_place_edit(project):
    project.metadata["labels"] = ["A"]
    project.save()
    project = Engagement.load(project.workdir)
    project.metadata["labels"].append("B")
    project.save()
    assert Engagement.load(project.workdir).metadata["labels"] == ["A", "B"]


def test_explicit_null_metadata_differs_from_missing_key(project):
    project.metadata["optional"] = None
    project.save()
    assert Engagement.load(project.workdir).metadata == {"optional": None}


def test_disjoint_key_merge_and_deletion(project):
    project.metadata["to_remove"] = "previous"
    project.save()
    other = Engagement.load(project.workdir)
    other.metadata["other"] = "B"
    other.save()
    del project.metadata["to_remove"]
    project.metadata["local"] = "A"
    project.save()
    assert Engagement.load(project.workdir).metadata == {"other": "B", "local": "A"}
