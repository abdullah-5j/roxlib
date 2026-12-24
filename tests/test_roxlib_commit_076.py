"""Offline 0.7.6 checks. Use pytest and an installed wheel, outside the repo.

All data and coordination files live in tmp_path. The replacement test pauses
A at its final findings-file swap. B attempts to replace the engagement during
that pause. If B is blocked by a shared lock, A continues after a bounded wait.
Keep the outcome checks if adapting hooks to another storage implementation.
"""

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from roxlib import Engagement
from roxlib._locking import file_lock
from roxlib.exceptions import RoxError


@pytest.fixture
def project(tmp_path):
    return Engagement.create("A", workdir=str(tmp_path / "qa"), scope=["a.invalid"])


def _start(script, tmp_path):
    return subprocess.Popen(
        [sys.executable, "-c", script, str(tmp_path)],
        env={**os.environ, "ROX_NO_BANNER": "1"},
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


def _wait(path, child, seconds=30):
    until = time.monotonic() + seconds
    while not path.exists():
        assert child.poll() is None, "worker exited before its signal"
        assert time.monotonic() < until, f"worker did not signal {path.name}"
        time.sleep(0.01)


def _finish(child):
    try:
        assert child.wait(timeout=35) == 0
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=10)


_REPLACE = """
from pathlib import Path
import sys, time
from roxlib import Engagement
from roxlib.exceptions import RoxError
root = Path(sys.argv[1])
(root / "ready").touch()
until = time.monotonic() + 30
while not (root / "swap").exists():
    if time.monotonic() >= until:
        raise TimeoutError("writer did not reach swap")
    time.sleep(0.01)
(root / "attempting").touch()
try:
    b = Engagement.create("B", workdir=str(root / "qa"), scope=["b.invalid"], overwrite=True)
except RoxError:
    outcome = "refused"
else:
    outcome = b.engagement_id
(root / "result").write_text(outcome, encoding="ascii")
"""


def test_replacement_during_first_write_never_inherits_old_row(project, tmp_path, monkeypatch):
    import roxlib.findings.store as backend

    swap = backend.replace_retry
    child = _start(_REPLACE, tmp_path)

    def pause(src, dst, *args, **kwargs):
        (tmp_path / "swap").touch()
        _wait(tmp_path / "attempting", child)
        try:
            child.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass  # a correct implementation may block replacement until commit
        return swap(src, dst, *args, **kwargs)

    monkeypatch.setattr(backend, "replace_retry", pause)
    rejected = False
    try:
        _wait(tmp_path / "ready", child)
        try:
            project.add_finding("A-only")
        except RoxError:
            rejected = True
    finally:
        (tmp_path / "swap").touch()
        _finish(child)

    assert (tmp_path / "attempting").exists()
    result = (tmp_path / "result").read_text(encoding="ascii")
    saved = Engagement.load(project.workdir)
    rows = saved.findings.list()
    if result == "refused":
        assert saved.engagement_id == project.engagement_id
        assert not rejected
        assert [r.title for r in rows] == ["A-only"]
        assert saved.verify_detailed().records == 1
    else:
        assert saved.engagement_id == result != project.engagement_id
        assert rows == [], "B inherited A's first finding during replacement"
        assert saved.verify_detailed().records == 0
        assert rejected


_HOLDER = """
from pathlib import Path
import sys, time
from roxlib._locking import file_lock
root = Path(sys.argv[1])
with file_lock(str(root / "data"), stale=0.1):
    (root / "holding").touch()
    until = time.monotonic() + 30
    while not (root / "release").exists():
        if time.monotonic() >= until:
            raise TimeoutError("missing release signal")
        time.sleep(0.01)
"""


def test_live_holder_keeps_exclusive_access_past_stale_threshold(tmp_path):
    child = _start(_HOLDER, tmp_path)
    try:
        _wait(tmp_path / "holding", child)
        time.sleep(0.25)  # shortened stale threshold instead of a 30-second wait
        with pytest.raises((RoxError, TimeoutError)):
            with file_lock(str(tmp_path / "data"), stale=0.1, timeout=0.3):
                pytest.fail("second writer entered while the first still held the lock")
    finally:
        (tmp_path / "release").touch()
        _finish(child)
    with file_lock(str(tmp_path / "data"), timeout=1):
        pass


def test_interrupted_copy_leaves_no_unindexed_bytes(project, tmp_path, monkeypatch):
    import roxlib.evidence.vault as backend

    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"synthetic QA fixture")

    def interrupt(src, dst, *args, **kwargs):
        dst.write(src.read(4))
        raise OSError("simulated mid-copy failure")

    with monkeypatch.context() as m:
        m.setattr(backend.shutil, "copyfileobj", interrupt)
        with pytest.raises((OSError, RoxError)):
            project.add_evidence(str(sample))
    saved = Engagement.load(project.workdir)
    assert saved.evidence.list() == []
    blobs = Path(project.workdir) / "evidence" / "blobs"
    assert [p for p in blobs.rglob("*") if p.is_file()] == []
    assert saved.verify_detailed().records == 0


def test_ordinary_save_does_not_replace_damaged_manifest(project):
    stale = Engagement.load(project.workdir)
    project.emergency_stop(reason="QA pause")
    manifest = Path(project.workdir) / "engagement.json"
    damaged = b'{"engagement_id":'
    manifest.write_bytes(damaged)
    assert not stale.allows("a.invalid")
    try:
        stale.save()
    except RoxError:
        pass
    assert not stale.allows("a.invalid"), "ordinary save restored stale authorization"
    assert manifest.read_bytes() == damaged
