"""A cross-process advisory file lock (stdlib only), used to serialize
read-modify-write on an engagement's files so concurrent sessions cannot lose or
cross-contaminate records.

It is an **OS-managed process lock** — ``fcntl.flock`` on POSIX, ``msvcrt.locking``
on Windows — taken on a persistent ``.lock`` file. The kernel owns it, which gives
the properties we need:

* **Exclusive while live**: a holder keeps the lock until it releases, no matter
  how much wall-clock time passes — there is no age-based theft of a live lock.
* **Crash release**: the kernel drops the lock when the owning process exits, so a
  crashed holder cannot wedge the tool (no stale-file cleanup, no delete races).
* **Fail-closed**: acquisition is bounded by a monotonic ``timeout``; if the lock
  is not obtained in time a :class:`roxlib.exceptions.LockError` is raised and the
  caller never proceeds unlocked.

Scope: an advisory, same-host lock over roxlib's own writers on a local
filesystem. It is not a distributed lock and is no database/ACID guarantee. The
``stale`` parameter is accepted for backward compatibility and ignored (the OS,
not a timer, decides liveness).
"""

from __future__ import annotations

import contextlib
import os
import sys
import time
from typing import Iterator, Optional

from .exceptions import LockError

if sys.platform == "win32":
    import msvcrt

    def _try_acquire(fd: int) -> bool:
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            return False

    def _release(fd: int) -> None:
        with contextlib.suppress(OSError):
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
else:
    import fcntl

    def _try_acquire(fd: int) -> bool:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            return False

    def _release(fd: int) -> None:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)


@contextlib.contextmanager
def file_lock(path: str, *, timeout: float = 10.0, stale: float = 30.0) -> Iterator[None]:
    # ``stale`` is accepted for backward compatibility and intentionally unused:
    # liveness is managed by the OS, not a timer.
    del stale
    lock = path + ".lock"
    # Owner-only on POSIX (least privilege for a private coordination file);
    # the mode is advisory on Windows. Same stable lock identity and same-user
    # cross-process coordination as before.
    fd = os.open(lock, os.O_CREAT | os.O_RDWR, 0o600)  # persistent, stable identity
    start = time.monotonic()
    try:
        while not _try_acquire(fd):
            if time.monotonic() - start > timeout:
                raise LockError(
                    f"could not acquire lock {lock} within {timeout}s; refusing to write unlocked"
                ) from None
            time.sleep(0.02)
        try:
            yield
        finally:
            _release(fd)
    finally:
        os.close(fd)


def read_text_retry(path: "os.PathLike[str] | str", *, attempts: int = 50, delay: float = 0.01) -> Optional[str]:
    """Read a text file, tolerating the brief window when another process is
    atomically replacing it (a transient Windows sharing violation). A genuinely
    absent file returns ``None``."""
    from pathlib import Path as _P

    p = _P(path)
    last: Optional[OSError] = None
    for _ in range(attempts):
        try:
            return p.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        except OSError as e:
            last = e
            time.sleep(delay)
    if last is not None:
        raise last
    return None


def create_exclusive(path: "os.PathLike[str] | str") -> bool:
    """Atomically create ``path`` only if it does not already exist.

    Returns ``True`` when this call created the file, ``False`` when it already
    existed (``O_EXCL`` conflict). Any other failure raises ``OSError``. This is
    the authoritative existence check for the append path: unlike ``Path.exists``
    plus a read, a transient false "missing" result cannot slip through, because
    an existing file always yields the file-exists conflict. Kept here (not in the
    ledger module) so a test that patches the ledger's ``os`` for an fsync probe
    does not also intercept this existence check."""
    try:
        # Owner-only on POSIX (the ledger may hold sensitive engagement data);
        # mode is advisory on Windows. Exclusive creation is preserved.
        fd = os.open(os.fspath(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        return False
    os.close(fd)
    return True


def replace_retry(src: "os.PathLike[str] | str", dst: "os.PathLike[str] | str",
                  *, attempts: int = 50, delay: float = 0.01) -> None:
    """``os.replace`` that tolerates a concurrent reader briefly holding the
    destination open (a transient Windows sharing violation)."""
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
