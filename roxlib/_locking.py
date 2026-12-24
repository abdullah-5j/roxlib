"""A cross-process advisory file lock (stdlib only), used to serialize
read-modify-write on the JSONL stores so concurrent sessions cannot lose each
other's records.

The lock is a ``.lock`` file created with ``O_EXCL`` (so creation is the atomic
acquire) that records the holder's PID. Its guarantees:

* **Fail-closed**: the critical section runs only while the lock is held; if it
  cannot be acquired within ``timeout`` a :class:`roxlib.exceptions.LockError`
  is raised and no write happens.
* **No time-based theft of a live lock**: a waiter reclaims the lock only when the
  recorded holder has released it (an explicit ``0`` marker) or its process is no
  longer alive. A *slow but live* writer keeps its lock no matter how much time
  passes. (A non-numeric/legacy lock file falls back to a generous time-based
  staleness check so a foreign stale file cannot wedge the tool forever.)
* **Self-healing**: on release the holder writes a ``0`` marker *before* trying to
  delete the file, so even if the delete loses a cross-process race on Windows the
  next waiter can still reclaim it; and a crashed holder's PID is detected as
  dead.
"""

from __future__ import annotations

import contextlib
import os
import sys
import time
from typing import Iterator, Optional

from .exceptions import LockError

_RELEASED = "0"


def _pid_alive(pid: int) -> bool:
    """Best-effort, side-effect-free check that process ``pid`` is running."""
    if pid <= 0:
        return False
    if sys.platform == "win32":
        try:
            import ctypes

            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            k = ctypes.windll.kernel32
            h = k.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not h:
                return False
            try:
                code = ctypes.c_ulong()
                if not k.GetExitCodeProcess(h, ctypes.byref(code)):
                    return True
                return code.value == STILL_ACTIVE
            finally:
                k.CloseHandle(h)
        except Exception:  # noqa: BLE001 - never crash the lock on a liveness probe
            return True
    try:
        os.kill(pid, 0)  # POSIX: signal 0 only probes, never kills
    except ProcessLookupError:
        return False
    except (PermissionError, OSError):
        return True
    return True


def _read_lock(lock: str) -> Optional[str]:
    try:
        with open(lock, encoding="ascii") as fh:
            return fh.read().strip()
    except (OSError, ValueError):
        return None


@contextlib.contextmanager
def file_lock(path: str, *, timeout: float = 10.0, stale: float = 120.0) -> Iterator[None]:
    lock = path + ".lock"
    fd: Optional[int] = None
    start = time.time()
    while True:
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_RDWR)
            os.write(fd, str(os.getpid()).encode("ascii"))
            break
        except (FileExistsError, PermissionError):
            content = _read_lock(lock)
            reclaim = False
            if content == _RELEASED:
                reclaim = True  # holder released but could not delete the file
            elif content is not None and content.isdigit():
                reclaim = not _pid_alive(int(content))  # steal only from a dead holder
            else:
                try:  # empty/non-numeric/unreadable: fall back to time-based staleness
                    reclaim = time.time() - os.path.getmtime(lock) > stale
                except OSError:
                    reclaim = False
            if reclaim:
                with contextlib.suppress(OSError):
                    os.unlink(lock)
                continue
            if time.time() - start > timeout:
                raise LockError(
                    f"could not acquire lock {lock} within {timeout}s; refusing to write unlocked"
                ) from None
            time.sleep(0.02)
    try:
        yield
    finally:
        # Mark released before unlinking, so a waiter can reclaim even if the
        # delete loses a cross-process race (Windows) and the file lingers.
        with contextlib.suppress(OSError):
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(fd, _RELEASED.encode("ascii"))
            os.ftruncate(fd, 1)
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
