"""Offline persistence checks for roxlib 0.7.4. Requires pytest and roxlib.

Run from outside the checkout against the installed wheel. All data is synthetic.
The process test uses public APIs. It is a stress test, so a single green run
does not rule out a race. The overlap helper provides a repeatable schedule for
the current file backend. If the lock moves earlier, adapt that scheduling hook
to use a second worker outside the lock, retaining the final-state checks.
"""

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from roxlib import Engagement
from roxlib.exceptions import RoxError


@pytest.fixture
def project(tmp_path):
    return Engagement.create("QA", scope=["demo.invalid"], workdir=str(tmp_path / "qa"))


_WORKER = """
import sys, time
from pathlib import Path
from roxlib import Engagement

wd, tag, n = sys.argv[1:]
p = Engagement.load(wd)
Path(wd, "ready-" + tag).touch()
deadline = time.monotonic() + 60
while not Path(wd, "start").exists():
    if time.monotonic() >= deadline:
        raise TimeoutError("start signal missing")
    time.sleep(0.01)
for _ in range(int(n)):
    p.add_finding("Repeat")
"""


def test_concurrent_duplicate_count_matches_successful_calls(project):
    """Each successful merge must increment occurrences exactly once."""
    project.add_finding("Repeat")
    wd = Path(project.workdir)
    processes, iterations = 4, 10
    children = []
    try:
        for i in range(processes):
            children.append(subprocess.Popen(
                [sys.executable, "-c", _WORKER, str(wd), str(i), str(iterations)],
                env={**os.environ, "ROX_NO_BANNER": "1"},
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            ))
        deadline = time.monotonic() + 60
        while len(list(wd.glob("ready-*"))) < processes:
            assert all(child.poll() is None for child in children), "worker exited before start"
            assert time.monotonic() < deadline, "workers failed to reach start barrier"
            time.sleep(0.01)
        (wd / "start").touch()
        codes = [child.wait(timeout=120) for child in children]
        assert codes == [0] * processes
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=10)

    saved = Engagement.load(project.workdir)
    expected = 1 + processes * iterations
    rows = saved.findings.list()
    assert saved.verify()
    assert saved.verify_detailed().records == expected
    assert len(rows) == 1
    assert rows[0].occurrences == expected, (
        f"{expected} successful calls and ledger records, "
        f"but only {rows[0].occurrences} occurrences persisted"
    )


def _overlap(monkeypatch, store, second_update):
    """Run B after A's snapshot was edited and before A's persistence step."""
    original = store._rewrite

    def interleave():
        monkeypatch.setattr(store, "_rewrite", original)
        second_update()
        return original()

    monkeypatch.setattr(store, "_rewrite", interleave)


def test_finding_status_preserves_assignment(project, monkeypatch):
    row = project.add_finding("Example")
    other = Engagement.load(project.workdir)
    _overlap(monkeypatch, project.findings, lambda: other.assign_finding(row.id, "B"))
    project.findings.set_status(row.id, "confirmed")
    saved = Engagement.load(project.workdir).findings.get(row.id)
    assert (saved.status, saved.assignee) == ("confirmed", "B")


def test_cleanup_restore_preserves_assignment(project, monkeypatch):
    row = project.register_cleanup("Example")
    other = Engagement.load(project.workdir)
    _overlap(monkeypatch, project.cleanup, lambda: other.assign_cleanup(row.id, "B"))
    project.cleanup.restore(row.id, by="A")
    saved = Engagement.load(project.workdir).cleanup.get(row.id)
    assert (saved.status, saved.assignee) == ("restored", "B")


def test_link_preserves_both_reverse_references(project, monkeypatch, tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_text("fixture", encoding="utf-8")
    ev = project.add_evidence(str(sample))
    a = project.add_finding("First")
    b = project.add_finding("Second")
    other = Engagement.load(project.workdir)
    _overlap(monkeypatch, project.evidence, lambda: other.link_evidence(b.id, ev.id))
    project.link_evidence(a.id, ev.id)
    saved = Engagement.load(project.workdir)
    for row in [a, b]:
        assert ev.id in saved.findings.get(row.id).evidence_ids
    assert set(saved.evidence.get(ev.id).finding_ids) == {a.id, b.id}


def test_metadata_round_trip(project):
    """Compatibility with the 0.7.3 save/load behavior."""
    project.metadata["ticket"] = "QA-42"
    project.save()
    assert Engagement.load(project.workdir).metadata.get("ticket") == "QA-42"


def test_replaced_engagement_rejects_previous_sessions_findings(project):
    """Replacing a pristine manifest must not mix two projects' records."""
    old_id = project.engagement_id
    try:
        replacement = Engagement.create(
            "New", scope=["new.invalid"], workdir=project.workdir, overwrite=True
        )
    except RoxError:
        assert Engagement.load(project.workdir).engagement_id == old_id
        return
    assert replacement.engagement_id != old_id
    try:
        project.add_finding("Old project only")
    except RoxError:
        pass
    saved = Engagement.load(replacement.workdir)
    assert saved.engagement_id == replacement.engagement_id
    assert saved.findings.list() == []
    assert saved.verify_detailed().records == 0
