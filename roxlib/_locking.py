"""A cross-process advisory file lock (stdlib only), used to serialize
read-modify-write on the JSONL stores so concurrent sessions cannot lose each
other's records.

The lock is a ``.lock`` file created with ``O_EXCL`` (creation is the atomic
acquire) and removed on release. Its guarantees:

* **Fail-closed**: the critical section runs only while the lock is held; if it
  cannot be acquired within ``timeout`` a :class:`roxlib.exceptions.LockError` is
  raised and no write happens.
* **Self-healing**: a lock whose file has not been touched for ``stale`` seconds
  is treated as abandoned by a crashed holder and reclaimed, so the tool can never
  wedge permanently. The acquire path never *opens/reads* the lock file (it only
  stats its mtime), which is what keeps release races off Windows: a waiter can
  never hold the lock file open and block the holder's delete.

Scope note: this is an advisory, same-host lock that serialises roxlib's own
writers. It is not a distributed lock and makes no database/ACID guarantee. A
critical section is a single short JSONL rewrite (milliseconds), well under
``stale``; a pathologically slow holder is the only case the staleness window is
meant to recover from.
"""

from __future__ import annotations

import contextlib
import os
import time
from typing import Iterator, Optional

from .exceptions import LockError


@contextlib.contextmanager
def file_lock(path: str, *, timeout: float = 10.0, stale: float = 30.0) -> Iterator[None]:
    lock = path + ".lock"
    fd: Optional[int] = None
    start = time.time()
    while True:
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            break
        except (FileExistsError, PermissionError):
            # Contended (Windows reports a pending-delete lock as PermissionError).
            # Only stat the mtime — never open the file — so we can't block a
            # concurrent holder's delete. Reclaim an abandoned (stale) lock.
            try:
                if time.time() - os.path.getmtime(lock) > stale:
                    os.unlink(lock)
                    continue
            except OSError:
                pass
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
