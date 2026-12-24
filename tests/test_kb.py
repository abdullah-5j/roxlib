import pytest

from veroxlib import kb
from veroxlib.exceptions import DependencyError
from veroxlib.foresight.knowledge import load_knowledge

SIGMA_RULE = """
title: LSASS Dump
id: t-1
level: high
logsource: {category: process_creation, product: windows}
detection: {selection: {CommandLine|contains: comsvcs}, condition: selection}
tags: [attack.credential_access, attack.t1003.001]
"""


def test_normalize_component():
    assert kb.normalize_component("Process: Process Creation") == "process_creation"
    assert kb.normalize_component("File Creation") == "file_creation"
    assert kb.normalize_component("Windows Registry Key Modification") == "windows_registry_key_modification"


def _fake_attack():
    return [
        kb.AttackTechnique("T1003.001", "LSASS Memory", ["credential-access"], ["Windows"], ["process_access", "process_creation"]),
        kb.AttackTechnique("T9999", "Made Up", ["discovery"], ["Windows"], ["process_creation", "totally_unknown_component"]),
    ]


def test_build_scaffold_maps_known_components_and_flags_unknown():
    scaffold = kb.build_scaffold(_fake_attack(), platform="windows")
    assert "T1003.001" in scaffold["techniques"] and "T9999" in scaffold["techniques"]
    # known component carried over with its sensor mapping
    assert "process_creation" in scaffold["data_components"]
    assert scaffold["data_components"]["process_creation"]["sensors"]
    # unknown component flagged in meta
    assert "totally_unknown_component" in scaffold["meta"]["unmapped_data_components"]
    # scaffolds are empty for a human to fill
    assert scaffold["techniques"]["T9999"]["indicators"] == []


def test_attack_coverage_against_pack():
    k = load_knowledge()
    cov = kb.attack_coverage(k, _fake_attack())
    assert cov["attack_total"] == 2
    assert cov["covered"] == 1            # T1003.001 is in the pack, T9999 is not
    assert "T9999" in cov["uncovered_sample"]
    assert 0 <= cov["coverage_pct"] <= 100


def test_sigma_coverage(tmp_path):
    (tmp_path / "r.yml").write_text(SIGMA_RULE, encoding="utf-8")
    sc = kb.sigma_coverage(load_knowledge(), str(tmp_path))
    assert sc["ruleset_rules"] == 1
    assert sc["techniques_with_rules"] >= 1
    assert sc["rules_per_technique"].get("T1003.001") == 1
    assert "T1070.001" in sc["techniques_without_rules"]


def test_write_scaffold_with_injected_techniques(tmp_path):
    out = tmp_path / "scaffold.json"
    n = kb.write_scaffold(str(out), platform="windows", techniques=_fake_attack())
    assert n == 2
    assert out.exists()


def test_fetch_attack_requires_extra():
    # Neither attackcti nor mitreattack-python is installed in the dev env.
    with pytest.raises(DependencyError):
        kb.fetch_attack_techniques()
