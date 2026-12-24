"""Content hashing for evidence integrity, streamed so large files never load
whole into memory."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Union

_CHUNK = 1024 * 1024  # 1 MiB


def sha256_file(path: Union[str, Path]) -> str:
    """Return the hex SHA-256 of a file, read in fixed-size chunks."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
