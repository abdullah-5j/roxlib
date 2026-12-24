"""Offline release checks for Roxlib 0.7.3, independent of the 25 earlier cases.

Use pytest with an installed wheel. All files are temporary. Scheduling hooks
pause a session just before persistence to exercise a repeatable interleaving.
If storage internals change, adapt the hooks to retain the same guarantees.
"""

from pathlib import Path

import pytest

from roxlib import Engagement
from roxlib._locking import file_lock
from roxlib.exceptions import RoxError


@pytest.fixture
def project(tmp_path):
    return Engagement.create("QA", scope=["fixture.invalid"], workdir=str(tmp_path / "demo"))


def test_busy_lock_must_not_allow_writing(tmp_path):
    # Model an already held lock for longer than the wait budget.
    path = tmp_path / "busy.jsonl"
    held = Path(str(path) + ".lock")
    held.write_text("held", encoding="utf-8")
    try:
        with file_lock(str(path), timeout=0.03, stale=60.0):
            pytest.fail("Entered critical section while the existing lock was held")
    except (RoxError, TimeoutError):
        assert held.read_text(encoding="utf-8") == "held"


@pytest.mark.parametrize("kind", ["cleanup", "findings"])
def test_add_must_preserve_concurrent_edit_to_existing_row(project, monkeypatch, kind):
    store = getattr(project, kind)
    add = store.register if kind == "cleanup" else store.add
    item = add("Existing")
    other = getattr(Engagement.load(project.workdir), kind)
    original = store._rewrite
    updates = []

    def overlap():
        if not updates:
            other.assign(item.id, "Operator B")
            updates.append(item.id)
        return original()

    monkeypatch.setattr(store, "_rewrite", overlap)
    try:
        add("Additional")
    except RoxError:
        pass
    assert updates == [item.id]
    persisted = getattr(Engagement.load(project.workdir), kind).get(item.id)
    assert persisted.assignee == "Operator B"


def test_stop_arriving_between_read_and_replace_is_preserved(project, monkeypatch):
    other = Engagement.load(project.workdir)
    original = project._write_manifest
    stops = []

    def overlap():
        if not stops:
            other.emergency_stop(reason="QA")
            stops.append("persisted")
        return original()

    monkeypatch.setattr(project, "_write_manifest", overlap)
    try:
        project.save()
    except RoxError:
        pass
    assert stops == ["persisted"]
    assert Engagement.load(project.workdir).authorization.emergency_stopped


def test_stale_save_preserves_closed_state(project):
    stale = Engagement.load(project.workdir)
    project.close()
    try:
        stale.save()
    except RoxError:
        pass
    assert Engagement.load(project.workdir).closed_at is not None


def test_stale_save_preserves_handover(project):
    stale = Engagement.load(project.workdir)
    project.set_operator("Operator B")
    try:
        stale.save()
    except RoxError:
        pass
    assert Engagement.load(project.workdir).operator == "Operator B"


def test_evidence_link_does_not_remove_another_sessions_addition(project, tmp_path, monkeypatch):
    sample = tmp_path / "first.txt"
    sample.write_text("first", encoding="utf-8")
    initial = project.add_evidence(str(sample))
    finding = project.add_finding("Example")
    other = Engagement.load(project.workdir)
    second = tmp_path / "second.txt"
    second.write_text("second", encoding="utf-8")
    original = project.evidence._rewrite
    added = []

    def overlap():
        if not added:
            added.append(other.add_evidence(str(second)).id)
        return original()

    monkeypatch.setattr(project.evidence, "_rewrite", overlap)
    try:
        project.link_evidence(finding.id, initial.id)
    except RoxError:
        pass
    assert len(added) == 1
    assert added[0] in {e.id for e in Engagement.load(project.workdir).evidence.list()}
