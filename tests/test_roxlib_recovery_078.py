"""Offline 0.7.8 persistence checks. All data is synthetic and temporary.

The replace hooks schedule a failure on either side of the real index swap.
Keep those boundaries and verify on reload if the storage layer changes.
"""

from pathlib import Path

import pytest

from roxlib import Engagement
from roxlib.exceptions import EngagementError, EvidenceError


@pytest.fixture
def project(tmp_path):
    return Engagement.create("QA", scope=["demo.invalid"], workdir=str(tmp_path / "qa"))


def test_rejected_close_then_metadata_save_preserves_other_close(project):
    item = project.register_cleanup("Mandatory work")
    other = Engagement.load(project.workdir)
    with pytest.raises(EngagementError):
        project.close()
    assert project.closed_at is None
    other.cleanup.restore(item.id)
    other.close()
    expected = Engagement.load(project.workdir).closed_at
    assert expected is not None
    project.metadata["ticket"] = "QA-1"
    project.save()
    saved = Engagement.load(project.workdir)
    assert saved.metadata["ticket"] == "QA-1"
    assert saved.closed_at == expected, "a failed close was replayed by a later metadata save"


def test_valid_duplicate_cannot_silently_reuse_corrupt_bytes(project, tmp_path):
    source = tmp_path / "sample.txt"
    source.write_bytes(b"valid")
    first = project.add_evidence(str(source))
    blob = Path(project.workdir) / "evidence" / first.stored_path
    blob.write_bytes(b"wrong")
    assert not project.evidence.verify(first.id)
    try:
        second = project.add_evidence(str(source))
    except EvidenceError:
        assert len(Engagement.load(project.workdir).evidence.list()) == 1
    else:
        saved = Engagement.load(project.workdir)
        assert saved.evidence.verify(second.id), "new capture reused a corrupt blob"
    assert blob.read_bytes() == b"wrong", "preserve the original for investigation"


def test_interrupt_after_index_swap_preserves_committed_blob(project, tmp_path, monkeypatch):
    import roxlib.evidence.vault as backend

    source = tmp_path / "sample.txt"
    source.write_bytes(b"fixture")
    original = backend.replace_retry
    swaps = []

    def interrupt_after_swap(src, dst, *args, **kwargs):
        original(src, dst, *args, **kwargs)
        swaps.append(Path(dst))
        raise KeyboardInterrupt("synthetic interruption after index swap")

    with monkeypatch.context() as m:
        m.setattr(backend, "replace_retry", interrupt_after_swap)
        with pytest.raises(KeyboardInterrupt):
            project.add_evidence(str(source))
    assert len(swaps) == 1
    saved = Engagement.load(project.workdir)
    records = saved.evidence.list()
    assert len(records) == 1, "the index swap completed"
    assert saved.evidence.verify(records[0].id), "cleanup removed committed evidence"


def test_precommit_failure_preserves_previous_capture_and_retry(project, tmp_path, monkeypatch):
    import roxlib.evidence.vault as backend

    source = tmp_path / "sample.txt"
    source.write_bytes(b"original")
    first = project.add_evidence(str(source))
    source.write_bytes(b"second")

    def fail_before_swap(*args, **kwargs):
        raise OSError("synthetic interruption before index swap")

    with monkeypatch.context() as m:
        m.setattr(backend, "replace_retry", fail_before_swap)
        with pytest.raises(OSError):
            project.add_evidence(str(source))
    saved = Engagement.load(project.workdir)
    assert saved.evidence.verify_all() == {first.id: True}
    retried = saved.add_evidence(str(source))
    assert Engagement.load(project.workdir).evidence.verify_all() == {
        first.id: True, retried.id: True,
    }
