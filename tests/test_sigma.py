from veroxlib.foresight.knowledge import load_knowledge
from veroxlib.foresight.sigma import load_sigma_ruleset, match_seed_rules, match_sigma_rules

SIGMA_RULE = """
title: LSASS Memory Dump via Comsvcs
id: test-lsass-1
level: high
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains:
      - comsvcs
      - MiniDump
  condition: selection
tags:
  - attack.credential_access
  - attack.t1003.001
"""


def test_seed_rules_match_only_their_technique():
    k = load_knowledge()
    matches = match_seed_rules(k, ["T1003.001"])
    assert matches and all(m.technique == "T1003.001" for m in matches)
    # a discovery technique with no seed rule yields nothing
    assert match_seed_rules(k, ["T1016"]) == []


def test_import_and_match_real_sigma(tmp_path):
    (tmp_path / "rule.yml").write_text(SIGMA_RULE, encoding="utf-8")
    name, rules = load_sigma_ruleset(str(tmp_path))
    assert rules and rules[0]["techniques"] == ["T1003.001"]
    assert rules[0]["level"] == "high"
    matches = match_sigma_rules(rules, name, ["T1003.001"])
    assert len(matches) == 1 and matches[0].source == name
    # does not match an unrelated technique
    assert match_sigma_rules(rules, name, ["T1016"]) == []


def test_ruleset_path_missing(tmp_path):
    import pytest

    from veroxlib.exceptions import RulesetError
    with pytest.raises(RulesetError):
        load_sigma_ruleset(str(tmp_path / "nope"))
