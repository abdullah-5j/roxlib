"""A cross-process advisory file lock (stdlib only), used to serialize
read-modify-write on the JSONL stores so concurrent sessions cannot lose each
other's records.

**Fail-closed**: the critical section is entered only while the lock is held. If
the lock cannot be acquired within ``timeout``, a :class:`roxlib.exceptions.LockError`
is raised and no work proceeds — a write is never performed unlocked. To avoid a
permanent wedge from a crashed holder, a lock file older than ``stale`` seconds is
treated as abandoned and stolen; that is the only way a write proceeds past a
pre-existing lock file.
"""

from __future__ import annotations

import contextlib
import os
import time
from typing import Iterator, Optional

from .exceptions import LockError


def read_text_retry(path: "os.PathLike[str] | str", *, attempts: int = 50, delay: float = 0.01) -> Optional[str]:
    """Read a text file, tolerating the brief window when another process is
    atomically replacing it.

    On Windows, opening a file while a concurrent ``os.replace`` targets it raises
    a transient sharing violation (``PermissionError``); retrying resolves it. A
    genuinely absent file returns ``None``. Any other error (and a persistent
    sharing violation) is raised after the attempts are exhausted.
    """
    import time as _t
    from pathlib import Path as _P

    p = _P(path)
    last: Optional[OSError] = None
    for _ in range(attempts):
        try:
            return p.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        except OSError as e:  # transient sharing violation during a concurrent replace
            last = e
            _t.sleep(delay)
    if last is not None:
        raise last
    return None


def replace_retry(src: "os.PathLike[str] | str", dst: "os.PathLike[str] | str",
                  *, attempts: int = 50, delay: float = 0.01) -> None:
    """``os.replace`` that tolerates a concurrent reader briefly holding the
    destination open (a transient Windows sharing violation); retries until the
    reader closes, then raises if it never succeeds."""
    last: Optional[OSError] = None
    for _ in range(attempts):
        try:
            os.replace(src, dst)
            return
        except OSError as e:
            last = e
            time.sleep(delay)
    if last is not None:
        raise last


@contextlib.contextmanager
def file_lock(path: str, *, timeout: float = 10.0, stale: float = 30.0) -> Iterator[None]:
    lock = path + ".lock"
    fd: Optional[int] = None
    start = time.time()
    while True:
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            break
        except FileExistsError:
            try:
                if time.time() - os.path.getmtime(lock) > stale:
                    os.unlink(lock)  # abandoned by a crashed holder; reclaim it
                    continue
            except OSError:
                pass
            if time.time() - start > timeout:
                raise LockError(
                    f"could not acquire lock {lock} within {timeout}s; refusing to write unlocked"
                ) from None
            time.sleep(0.02)
        except PermissionError:
            # Windows raises ERROR_ACCESS_DENIED (not FileExistsError) when the
            # lock file is momentarily held or pending deletion by another
            # process. Treat it as contention and retry within the budget.
            if time.time() - start > timeout:
                raise LockError(
                    f"could not acquire lock {lock} within {timeout}s; refusing to write unlocked"
                ) from None
            time.sleep(0.02)
    try:
        yield
    finally:
        if fd is not None:
            os.close(fd)
            with contextlib.suppress(OSError):
                os.unlink(lock)
