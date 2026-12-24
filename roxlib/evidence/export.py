"""Controlled export of evidence: a single file, or a portable engagement
archive (a zip of the metadata index plus the stored blobs)."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING, List

if TYPE_CHECKING:  # avoid an import cycle at runtime
    from .models import Evidence


def build_archive(root: Path, records: List["Evidence"], dest_zip: str, *, include_blobs: bool = True) -> str:
    """Write a portable zip of the vault: ``manifest.json`` plus every blob.

    Returns the path written. The manifest is the full metadata index so the
    archive is self-describing and verifiable on another machine.
    """
    dest = Path(dest_zip)
    dest.parent.mkdir(parents=True, exist_ok=True)
    manifest = {"schema": 1, "evidence": [r.to_dict() for r in records]}
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(manifest, indent=2))
        if include_blobs:
            seen: set[str] = set()
            for r in records:
                if r.stored_path in seen:   # deduplicated blobs are shared
                    continue
                seen.add(r.stored_path)
                blob = root / r.stored_path
                if blob.is_file():
                    zf.write(blob, arcname=r.stored_path)
    return str(dest)
