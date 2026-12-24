"""Knowledge-base tooling: pull full MITRE ATT&CK and analyse/scaffold packs.

This is the ``verox kb`` surface. It answers three questions:

- **ATT&CK coverage** — of all ATT&CK techniques for a platform, how many does a
  pack cover? (needs the ``[attack]`` extra to pull live ATT&CK data).
- **Sigma coverage** — for a pack's techniques, how many are covered by *your*
  SigmaHQ ruleset? (needs the ``[sigma]`` extra + a rule directory).
- **Scaffold** — generate a pack skeleton for every ATT&CK technique, with data
  components normalised to Verox's telemetry map, ready for a human to curate
  indicators, command signatures and quieter alternatives.

The engine never needs this at runtime — it ships a curated pack. ``kb`` is for
*extending* coverage from authoritative sources.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .exceptions import DependencyError
from .foresight.knowledge import Knowledge, load_knowledge
from .foresight.sigma import load_sigma_ruleset


@dataclass
class AttackTechnique:
    id: str
    name: str
    tactics: List[str] = field(default_factory=list)
    platforms: List[str] = field(default_factory=list)
    data_components: List[str] = field(default_factory=list)


def normalize_component(name: str) -> str:
    """Normalise an ATT&CK data-component name to a Verox pack key.

    "Process: Process Creation" / "Process Creation" -> "process_creation".
    """
    text = str(name or "").split(":")[-1].strip().lower()
    return "_".join(text.replace("/", " ").replace("-", " ").split())


def fetch_attack_techniques(domain: str = "enterprise-attack", platform: Optional[str] = None) -> List[AttackTechnique]:
    """Pull techniques from live MITRE ATT&CK (needs the ``[attack]`` extra).

    Tries ``attackcti`` (TAXII) then ``mitreattack-python`` (STIX). Raises
    :class:`DependencyError` if neither is available.
    """
    techniques = _fetch_via_attackcti(domain) or _fetch_via_mitreattack(domain)
    if techniques is None:
        raise DependencyError(
            "Pulling ATT&CK needs an extra: pip install 'veroxlib[attack]' (attackcti or mitreattack-python)"
        )
    if platform:
        plat = platform.lower()
        techniques = [t for t in techniques if not t.platforms or any(plat in p.lower() for p in t.platforms)]
    return techniques


def _fetch_via_attackcti(domain: str) -> Optional[List[AttackTechnique]]:  # pragma: no cover - network/optional
    try:
        from attackcti import attack_client  # type: ignore
    except Exception:
        return None
    try:
        lift = attack_client()
        raw = lift.get_techniques() if domain == "enterprise-attack" else lift.get_techniques()
        out: List[AttackTechnique] = []
        for t in raw:
            ext = next((r for r in getattr(t, "external_references", []) if getattr(r, "source_name", "") == "mitre-attack"), None)
            tid = getattr(ext, "external_id", "") if ext else ""
            if not tid:
                continue
            out.append(AttackTechnique(
                id=tid,
                name=getattr(t, "name", tid),
                platforms=list(getattr(t, "x_mitre_platforms", []) or []),
                data_components=[normalize_component(x) for x in getattr(t, "x_mitre_data_sources", []) or []],
            ))
        return out or None
    except Exception:
        return None


def _fetch_via_mitreattack(domain: str) -> Optional[List[AttackTechnique]]:  # pragma: no cover - network/optional
    try:
        from mitreattack.stix20 import MitreAttackData  # type: ignore
    except Exception:
        return None
    try:
        import tempfile
        import urllib.request

        # Constant https URL to MITRE's official CTI repository (domain is a fixed
        # enum-like value, never attacker-controlled).
        url = f"https://raw.githubusercontent.com/mitre/cti/master/{domain}/{domain}.json"
        if not url.startswith("https://raw.githubusercontent.com/mitre/cti/"):
            raise DependencyError("Refusing to fetch from an unexpected ATT&CK source")
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as fh:
            urllib.request.urlretrieve(url, fh.name)  # nosec B310 - fixed https MITRE CTI URL
            data = MitreAttackData(fh.name)
        out: List[AttackTechnique] = []
        for t in data.get_techniques(remove_revoked_deprecated=True):
            tid = data.get_attack_id(t.id)
            if not tid:
                continue
            out.append(AttackTechnique(
                id=tid,
                name=getattr(t, "name", tid),
                platforms=list(getattr(t, "x_mitre_platforms", []) or []),
                data_components=[normalize_component(x) for x in getattr(t, "x_mitre_data_sources", []) or []],
            ))
        return out or None
    except Exception:
        return None


def attack_coverage(knowledge: Knowledge, techniques: List[AttackTechnique]) -> Dict[str, Any]:
    """How much of ATT&CK (``techniques``) does ``knowledge`` already cover?"""
    covered_ids = set(knowledge.all_technique_ids())
    attack_ids = [t.id for t in techniques]
    covered = [tid for tid in attack_ids if tid in covered_ids]
    uncovered = [tid for tid in attack_ids if tid not in covered_ids]
    total = len(attack_ids) or 1
    return {
        "attack_total": len(attack_ids),
        "covered": len(covered),
        "coverage_pct": round(100.0 * len(covered) / total, 1),
        "uncovered_sample": uncovered[:40],
    }


def sigma_coverage(knowledge: Knowledge, ruleset_path: str) -> Dict[str, Any]:
    """For the pack's techniques, how many are covered by a Sigma ruleset?"""
    name, rules = load_sigma_ruleset(ruleset_path)
    counts: Dict[str, int] = {}
    for r in rules:
        for tid in r.get("techniques", []):
            counts[tid] = counts.get(tid, 0) + 1
    pack_ids = knowledge.all_technique_ids()
    with_rules = [tid for tid in pack_ids if counts.get(tid)]
    without_rules = [tid for tid in pack_ids if not counts.get(tid)]
    return {
        "ruleset": name,
        "ruleset_rules": len(rules),
        "pack_techniques": len(pack_ids),
        "techniques_with_rules": len(with_rules),
        "techniques_without_rules": without_rules,
        "rules_per_technique": {tid: counts[tid] for tid in with_rules},
    }


def build_scaffold(techniques: List[AttackTechnique], *, platform: str = "windows", sensor_map: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Build a pack skeleton for ``techniques`` to be curated by hand.

    Known data components (present in ``sensor_map``) are carried over so their
    telemetry resolves immediately; unknown ones are kept but flagged.
    """
    if sensor_map is None:
        sensor_map = load_knowledge(platform=platform).data.get("data_components", {})
    out_components: Dict[str, Any] = {}
    out_techniques: Dict[str, Any] = {}
    unmapped: set = set()
    for t in techniques:
        known = [c for c in t.data_components if c in sensor_map]
        for c in known:
            out_components[c] = sensor_map[c]
        for c in t.data_components:
            if c not in sensor_map:
                unmapped.add(c)
        out_techniques[t.id] = {
            "name": t.name,
            "tactic": (t.tactics or ["unknown"])[0],
            "data_components": known or t.data_components,
            "indicators": [],
            "command_patterns": [],
            "alternatives": [],
            "_todo": "curate indicators, command_patterns, alternatives, and rules",
        }
    return {
        "meta": {
            "version": "0.0.0-scaffold",
            "platform": platform,
            "generated": datetime.now(timezone.utc).isoformat(),
            "note": "Auto-generated scaffold from MITRE ATT&CK. Curate before use.",
            "unmapped_data_components": sorted(unmapped),
        },
        "data_components": out_components,
        "techniques": out_techniques,
        "rules": [],
    }


def write_scaffold(path: str, *, platform: str = "windows", domain: str = "enterprise-attack", techniques: Optional[List[AttackTechnique]] = None) -> int:
    """Fetch ATT&CK (or use provided ``techniques``) and write a scaffold pack. Returns the count."""
    techs = techniques if techniques is not None else fetch_attack_techniques(domain, platform=platform)
    scaffold = build_scaffold(techs, platform=platform)
    Path(path).write_text(json.dumps(scaffold, indent=2), encoding="utf-8")
    return len(techs)


__all__ = [
    "AttackTechnique",
    "normalize_component",
    "fetch_attack_techniques",
    "attack_coverage",
    "sigma_coverage",
    "build_scaffold",
    "write_scaffold",
]
