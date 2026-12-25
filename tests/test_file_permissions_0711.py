"""Regression coverage for least-privilege creation of the ledger and lock files
(roxlib/_locking.py), addressing the `py/overly-permissive-file` findings.

New private files are created owner-only (0o600) on POSIX; the mode is advisory
on Windows. We never chmod pre-existing files, and same-user cross-process lock
coordination is unchanged. POSIX mode assertions use an *isolated subprocess*
that sets umask(0), so the test neither depends on nor mutates the runner's umask.
Synthetic data in temporary directories only.
"""
import os
import stat
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits; Windows ignores them")


def _run_child(code: str, *args: str) -> str:
    proc = subprocess.run(
        [sys.executable, "-I", "-c", textwrap.dedent(code), *args],
        capture_output=True, text=True, timeout=60,
        env={**os.environ, "ROX_NO_BANNER": "1"},
    )
    assert proc.returncode == 0, f"child failed: {proc.stderr}\n{proc.stdout}"
    return proc.stdout.strip()


@posix_only
def test_new_ledger_file_is_owner_only(tmp_path):
    path = str(tmp_path / "ledger.jsonl")
    out = _run_child(
        """
        import os, stat, sys
        os.umask(0)  # isolated: exact requested mode, no runner-umask dependence
        from roxlib.ledger import OperationLedger
        p = sys.argv[1]
        OperationLedger(p).record_event(action="x", actor="t")
        print("ledger", oct(stat.S_IMODE(os.stat(p).st_mode)))
        print("lock", oct(stat.S_IMODE(os.stat(p + ".lock").st_mode)))
        """,
        path,
    )
    modes = dict(line.split() for line in out.splitlines())
    assert modes["ledger"] == "0o600", modes
    assert modes["lock"] == "0o600", modes  # the lock file created during the append


@posix_only
def test_new_lock_file_is_owner_only(tmp_path):
    base = str(tmp_path / "coord")
    out = _run_child(
        """
        import os, stat, sys
        os.umask(0)
        from roxlib._locking import file_lock
        base = sys.argv[1]
        with file_lock(base):
            print(oct(stat.S_IMODE(os.stat(base + ".lock").st_mode)))
        """,
        base,
    )
    assert out == "0o600", out


@posix_only
def test_existing_file_permissions_are_not_changed(tmp_path):
    from roxlib.ledger import OperationLedger

    path = tmp_path / "ledger.jsonl"
    log = OperationLedger(str(path))
    log.record_event(action="first", actor="t")  # creates ledger + lock
    lock = Path(str(path) + ".lock")
    # Simulate pre-existing files with broader perms; we must NOT silently chmod.
    os.chmod(path, 0o644)
    os.chmod(lock, 0o644)
    OperationLedger(str(path)).record_event(action="second", actor="t")  # append
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o644, "existing ledger perms changed"
    assert stat.S_IMODE(os.stat(lock).st_mode) == 0o644, "existing lock perms changed"
    assert OperationLedger(str(path)).verify()


def test_same_user_cross_process_lock_still_coordinates(tmp_path):
    # Cross-platform: least-privilege creation must not break same-user
    # cross-process coordination on the shared lock.
    from roxlib.ledger import OperationLedger

    path = str(tmp_path / "ledger.jsonl")
    OperationLedger(path).record_event(action="first", actor="t")
    out = _run_child(
        """
        import sys
        from roxlib.ledger import OperationLedger
        lg = OperationLedger(sys.argv[1])
        lg.record_event(action="from-child", actor="other")
        assert lg.verify()
        print("OK")
        """,
        path,
    )
    assert out == "OK", out
    final = OperationLedger(path)
    assert final.verify()
    assert [r.action for r in final.entries()] == ["first", "from-child"]
