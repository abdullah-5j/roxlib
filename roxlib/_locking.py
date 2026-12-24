"""A best-effort cross-process advisory file lock (stdlib only).

Used to serialize read-modify-write on the JSONL stores so concurrent sessions
cannot lose each other's records. It never deadlocks: a stale lock (older than
``stale`` seconds) is stolen, and after ``timeout`` seconds we proceed anyway so
a crashed holder can never wedge the tool. Writers additionally merge with the
on-disk state inside the lock, so even the brief unlocked window is safe.
"""

from __future__ import annotations

import contextlib
import os
import time
from typing import Iterator, Optional


@contextlib.contextmanager
def file_lock(path: str, *, timeout: float = 5.0, stale: float = 30.0) -> Iterator[None]:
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
                    os.unlink(lock)
                    continue
            except OSError:
                pass
            if time.time() - start > timeout:
                break
            time.sleep(0.02)
    try:
        yield
    finally:
        if fd is not None:
            os.close(fd)
            with contextlib.suppress(OSError):
                os.unlink(lock)
