"""Load and query the Verox knowledge pack (bundled curated seed, or a custom one)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..exceptions import KnowledgeError, UnknownTechnique
from .model import Alternative, Indicator, TechniqueRef, TelemetryEvent

_PACKAGE = "veroxlib.knowledge"
_PACK_FILES = {"windows": "pack.json", "linux": "pack_linux.json"}
SUPPORTED_PLATFORMS = tuple(_PACK_FILES)


def _read_bundled(platform: str) -> str:
    pack_file = _PACK_FILES.get(platform, _PACK_FILES["windows"])
    # Primary: importlib.resources (works now that knowledge is a real subpackage).
    try:
        from importlib.resources import files

        return files(_PACKAGE).joinpath(pack_file).read_text(encoding="utf-8")
    except Exception:
        pass
    # Fallback: read the file relative to this module (robust on any Python/layout).
    fs_path = Path(__file__).resolve().parent.parent / "knowledge" / pack_file
    try:
        return fs_path.read_text(encoding="utf-8")
    except OSError as e:  # pragma: no cover - only if the pack is genuinely missing
        raise KnowledgeError(f"Could not read bundled knowledge pack {pack_file}: {e}") from e


@dataclass
class Knowledge:
    """A parsed knowledge pack with typed accessors."""

    data: Dict[str, Any]

    # ---- meta ----
    @property
    def meta(self) -> Dict[str, Any]:
        return self.data.get("meta", {})

    @property
    def version(self) -> str:
        return str(self.meta.get("version", "unknown"))

    # ---- data components / sensors ----
    def data_component(self, key: str) -> Dict[str, Any]:
        dc = self.data.get("data_components", {}).get(key)
        if not isinstance(dc, dict):
            raise KnowledgeError(f"Unknown data component: {key!r}")
        return dc

    def telemetry_for_components(self, components: List[str]) -> List[TelemetryEvent]:
        events: List[TelemetryEvent] = []
        for key in components:
            dc = self.data.get("data_components", {}).get(key)
            if not isinstance(dc, dict):
                continue
            name = str(dc.get("name", key))
            for sensor, ids in (dc.get("sensors") or {}).items():
                for eid in ids:
                    events.append(
                        TelemetryEvent(sensor=str(sensor), event_id=eid, data_component=key, description=name)
                    )
        return events

    # ---- techniques ----
    def has_technique(self, tid: str) -> bool:
        return tid in self.data.get("techniques", {})

    def technique_raw(self, tid: str) -> Dict[str, Any]:
        t = self.data.get("techniques", {}).get(tid)
        if not isinstance(t, dict):
            raise UnknownTechnique(f"Technique {tid!r} is not in the knowledge pack")
        return t

    def technique_ref(self, tid: str) -> TechniqueRef:
        t = self.technique_raw(tid)
        return TechniqueRef(id=tid, name=str(t.get("name", tid)), tactic=str(t.get("tactic", "")))

    def components_for(self, tid: str) -> List[str]:
        return [str(c) for c in self.technique_raw(tid).get("data_components", [])]

    def indicators_for(self, tid: str) -> List[Indicator]:
        out: List[Indicator] = []
        for raw in self.technique_raw(tid).get("indicators", []):
            if isinstance(raw, dict):
                out.append(
                    Indicator(
                        id=str(raw.get("id", "")),
                        description=str(raw.get("description", "")),
                        loudness=str(raw.get("loudness", "info")),
                        data_component=str(raw.get("data_component", "")),
                    )
                )
        return out

    def alternatives_for(self, tid: str) -> List[Alternative]:
        out: List[Alternative] = []
        for raw in self.technique_raw(tid).get("alternatives", []):
            if isinstance(raw, dict):
                out.append(
                    Alternative(
                        objective=str(raw.get("objective", "")),
                        option=str(raw.get("option", "")),
                        rationale=str(raw.get("rationale", "")),
                        expected_delta=int(raw.get("expected_delta", 0)),
                    )
                )
        return out

    def command_patterns(self, tid: str) -> List[Dict[str, Any]]:
        return [p for p in self.technique_raw(tid).get("command_patterns", []) if isinstance(p, dict)]

    def all_technique_ids(self) -> List[str]:
        return sorted(self.data.get("techniques", {}).keys())

    # ---- seed rules ----
    def seed_rules(self) -> List[Dict[str, Any]]:
        return [r for r in self.data.get("rules", []) if isinstance(r, dict)]


def load_knowledge(path: Optional[str] = None, *, platform: str = "windows") -> Knowledge:
    """Load a bundled pack for ``platform`` (windows/linux), or a custom pack JSON.

    An unrecognised platform falls back to the Windows pack; callers surface a note.
    """
    if path is not None:
        try:
            raw = json.loads(open(path, encoding="utf-8").read())
        except (OSError, ValueError) as e:
            raise KnowledgeError(f"Could not load knowledge pack {path}: {e}") from e
        return Knowledge(data=raw)
    return _default_knowledge(platform if platform in SUPPORTED_PLATFORMS else "windows")


@lru_cache(maxsize=4)
def _default_knowledge(platform: str) -> Knowledge:
    return Knowledge(data=json.loads(_read_bundled(platform)))


__all__ = ["Knowledge", "load_knowledge"]
