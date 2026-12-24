"""Offline persistence checks for an installed roxlib wheel, using synthetic data.

The hooks model a disk error, a changing input and a second engagement session.
When moving those boundaries, adapt the hooks and keep the checks after reload.
"""

import os

import pytest

from roxlib import Engagement
from roxlib.exceptions import RoxError


@pytest.fixture
def project(tmp_path):
    return Engagement.create("QA", scope=["demo.invalid"], workdir=str(tmp_path / "qa"))


def test_index_sync_error_never_leaves_missing_evidence(project, tmp_path, monkeypatch):
    """After a sync failure remove both the index entry and blob, or keep both."""
    import roxlib.evidence.vault as backend

    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"fixture")
    faults = []

    class VaultIO:
        def __getattr__(self, key):
            return getattr(os, key)

        def fsync(self, fd):
            if not faults:
                faults.append(fd)
                raise OSError("synthetic vault sync failure")
            return os.fsync(fd)

    with monkeypatch.context() as m:
        m.setattr(backend, "os", VaultIO())
        try:
            project.add_evidence(str(sample))
        except (OSError, RoxError):
            pass
    assert faults, "the test must reach the injected sync failure"
    saved = Engagement.load(project.workdir)
    assert all(saved.evidence.verify_all().values()), "index references missing or invalid bytes"
    # Retrying the same input must also return a usable item.
    retried = saved.add_evidence(str(sample))
    assert Engagement.load(project.workdir).evidence.verify(retried.id)


def test_changed_source_is_detected_or_stored_consistently(project, tmp_path, monkeypatch):
    """A successful add must verify even if the source changes before copying."""
    import roxlib.evidence.vault as backend

    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"first")
    digest = backend.sha256_file
    updates = []

    def change_after_hash(path):
        result = digest(path)
        if path == sample and not updates:
            sample.write_bytes(b"other")
            updates.append(True)
        return result

    with monkeypatch.context() as m:
        m.setattr(backend, "sha256_file", change_after_hash)
        try:
            added = project.add_evidence(str(sample))
        except RoxError:
            added = None
    assert updates, "adapt the timing hook if hashing moves to a staged copy"
    saved = Engagement.load(project.workdir)
    if added is None:
        assert saved.evidence.list() == []
    else:
        assert saved.evidence.verify(added.id), "successfully added evidence fails verification"


def test_close_rechecks_mandatory_work_at_commit(project, monkeypatch):
    """B finishes registering a mandatory task before A starts saving closure."""
    other = Engagement.load(project.workdir)
    original = project._write_manifest
    registered = []

    def overlap():
        monkeypatch.setattr(project, "_write_manifest", original)
        registered.append(other.register_cleanup("Required", mandatory=True).id)
        return original()

    monkeypatch.setattr(project, "_write_manifest", overlap)
    try:
        project.close()
    except RoxError:
        pass
    saved = Engagement.load(project.workdir)
    assert len(registered) == 1
    assert [item.id for item in saved.cleanup.outstanding()] == registered
    assert saved.closed_at is None, "normal closure committed with outstanding mandatory work"
