"""Genuine multi-process concurrency: separate OS processes write to the same
engagement at once. Proves the file lock + dirty-row persistence preserve every
record (and keep the ledger chain intact) under real contention, not just the
deterministic interleaving of the regression suites.
"""

import os
import subprocess
import sys

import pytest

from roxlib import Engagement

# Each worker process loads the engagement and performs `k` writes with unique
# tags, so no two processes' records collide (and findings don't dedup-merge).
_WORKER = (
    "import sys, os;"
    "os.environ['ROX_NO_BANNER']='1';"
    "from roxlib import Engagement;"
    "wd, method, tag, k = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]);"
    "eng = Engagement.load(wd);"
    "fn = getattr(eng, method);"
    "[fn(f'{tag}-{i}') for i in range(k)]"
)


@pytest.mark.parametrize("method,group,field", [
    ("add_finding", "findings", "title"),
    ("register_cleanup", "cleanup", "description"),
])
def test_independent_processes_preserve_all_records(tmp_path, method, group, field):
    wd = str(tmp_path / "eng")
    Engagement.create("P", scope=["host.invalid"], operator="lead", workdir=wd)

    n_proc, per = 4, 10
    env = {**os.environ, "ROX_NO_BANNER": "1"}
    procs = [
        subprocess.Popen([sys.executable, "-c", _WORKER, wd, method, f"P{p}", str(per)], env=env)
        for p in range(n_proc)
    ]
    for pr in procs:
        assert pr.wait(timeout=120) == 0, "a worker process failed"

    store = getattr(Engagement.load(wd), group)
    rows = store.list()
    labels = {getattr(r, field) for r in rows}
    expected = {f"P{p}-{i}" for p in range(n_proc) for i in range(per)}
    assert len(rows) == n_proc * per          # nothing lost or duplicated
    assert labels == expected
    # the operation ledger took a concurrent append per write and is still intact
    assert Engagement.load(wd).verify() is True
