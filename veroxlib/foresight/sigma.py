"""Detection-rule matching.

Two rule sources, matched uniformly against a forecast's techniques and modeled
telemetry (we are pre-execution, so we match by technique + data component, not by
concrete field values of an attacker-controlled command):

- the bundled **verox-seed** rules (offline, deterministic baseline);
- an imported **real SigmaHQ ruleset** directory (``--ruleset``), parsed with
  PyYAML (the ``[sigma]`` extra) — matched via its ``tags: attack.tXXXX`` and
  ``logsource.category``, so your own detection coverage drives the forecast.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Tuple

from ..exceptions import DependencyError, RulesetError
from .knowledge import Knowledge
from .model import RuleMatch

_SIGMA_LEVELS = {"informational": "info", "info": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}


def _applies(techniques: List[str], want_techniques: List[str]) -> Optional[str]:
    # A rule is relevant to a planned action only if it detects one of the
    # action's techniques. We deliberately do NOT match on a shared generic data
    # component (e.g. "process creation"), which would make unrelated rules fire.
    overlap = [t for t in techniques if t in want_techniques]
    if overlap:
        return f"rule maps to {', '.join(overlap)}"
    return None


def match_seed_rules(knowledge: Knowledge, technique_ids: List[str]) -> List[RuleMatch]:
    out: List[RuleMatch] = []
    for r in knowledge.seed_rules():
        tech = str(r.get("technique", ""))
        why = _applies([tech] if tech else [], technique_ids)
        if why is None:
            continue
        out.append(
            RuleMatch(
                id=str(r.get("id", "")),
                title=str(r.get("title", "")),
                level=str(r.get("level", "medium")),
                source=str(r.get("source", "verox-seed")),
                technique=tech or (technique_ids[0] if technique_ids else ""),
                why=why,
            )
        )
    return out


def _normalize_sigma_rule(doc: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not isinstance(doc, dict) or "detection" not in doc:
        return None
    tags = doc.get("tags") or []
    techniques = []
    for tag in tags:
        t = str(tag).lower()
        if t.startswith("attack.t"):
            techniques.append(t.split(".", 1)[1].upper())
    logsource = doc.get("logsource") or {}
    category = str(logsource.get("category") or logsource.get("service") or "")
    level = _SIGMA_LEVELS.get(str(doc.get("level", "medium")).lower(), "medium")
    return {
        "id": str(doc.get("id", doc.get("title", "sigma-rule"))),
        "title": str(doc.get("title", "Sigma rule")),
        "level": level,
        "techniques": techniques,
        "category": category,
    }


def load_sigma_ruleset(path: str) -> Tuple[str, List[Dict[str, Any]]]:
    """Parse a directory (or file) of SigmaHQ YAML rules. Returns (name, rules)."""
    try:
        import yaml  # type: ignore
    except Exception as e:  # pragma: no cover
        raise DependencyError("Importing a Sigma ruleset needs PyYAML (pip install verox[sigma])") from e

    files: List[str] = []
    if os.path.isdir(path):
        for root, _dirs, names in os.walk(path):
            for n in names:
                if n.endswith((".yml", ".yaml")):
                    files.append(os.path.join(root, n))
    elif os.path.isfile(path):
        files = [path]
    else:
        raise RulesetError(f"Ruleset path not found: {path}")

    rules: List[Dict[str, Any]] = []
    for fp in files:
        try:
            with open(fp, encoding="utf-8") as f:
                for doc in yaml.safe_load_all(f):
                    norm = _normalize_sigma_rule(doc)
                    if norm is not None:
                        rules.append(norm)
        except Exception:
            continue
    return os.path.basename(path.rstrip("/\\")) or "ruleset", rules


def match_sigma_rules(rules: List[Dict[str, Any]], source: str, technique_ids: List[str]) -> List[RuleMatch]:
    out: List[RuleMatch] = []
    for r in rules:
        why = _applies(r.get("techniques", []), technique_ids)
        if why is None:
            continue
        matched_tech = next((t for t in r.get("techniques", []) if t in technique_ids), technique_ids[0] if technique_ids else "")
        out.append(RuleMatch(id=r["id"], title=r["title"], level=r["level"], source=source, technique=matched_tech, why=why))
    return out


__all__ = ["match_seed_rules", "load_sigma_ruleset", "match_sigma_rules"]
