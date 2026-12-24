import pytest

from veroxlib import forecast
from veroxlib.exceptions import ClassificationError, UnknownTechnique


def test_technique_forecast_fields():
    fc = forecast("T1003.001")
    assert fc.techniques[0].id == "T1003.001"
    assert fc.techniques[0].tactic == "credential-access"
    assert fc.telemetry  # expands data components to sensor events
    assert any(e.sensor == "sysmon" and e.event_id == 10 for e in fc.telemetry)  # Process Access
    assert fc.matched_rules and all(r.technique == "T1003.001" for r in fc.matched_rules)
    assert fc.alternatives
    assert 0 <= fc.score <= 100
    assert fc.level in {"critical", "high", "medium", "low", "info"}


def test_score_ordering_is_sane():
    loud = forecast("T1070.001").score      # clear event logs
    lsass = forecast("T1003.001").score     # credential dump
    sam = forecast("T1003.002").score       # SAM hive
    quiet = forecast("T1016").score         # ipconfig discovery
    assert loud > lsass > sam > quiet
    assert forecast("T1070.001").level == "critical"
    assert forecast("T1016").level == "info"
    assert quiet == 0


def test_only_relevant_rules_fire():
    # An LSASS dump must not light up scheduled-task / account-creation rules
    # just because they share a generic "process creation" component.
    fc = forecast("T1003.001")
    ids = {r.id for r in fc.matched_rules}
    assert "veroxlib-schtasks-create" not in ids
    assert "veroxlib-local-account-4720" not in ids


def test_command_is_classified_by_behavior():
    fc = forecast(command="reg save hklm\\sam out.hiv")
    assert [t.id for t in fc.techniques] == ["T1003.002"]
    fc2 = forecast(command="wevtutil cl Security")
    assert fc2.techniques[0].id == "T1070.001"
    assert fc2.level == "critical"


def test_unknown_command_is_honest():
    fc = forecast(command="frobnicate the widget")
    assert fc.unknown is True
    assert fc.score == 0
    assert fc.matched_rules == []
    assert fc.notes


def test_positional_autodetects_technique_vs_command():
    assert forecast("T1082").techniques[0].id == "T1082"
    assert forecast("systeminfo").techniques[0].id == "T1082"


def test_unknown_technique_raises():
    with pytest.raises(UnknownTechnique):
        forecast("T9999.999")


def test_no_input_raises():
    with pytest.raises(ClassificationError):
        forecast()


def test_unsupported_platform_falls_back_with_note():
    fc = forecast("T1003.001", platform="macos")
    assert any("macos" in n for n in fc.notes)


def test_linux_platform_pack():
    fc = forecast("T1003.008", platform="linux")  # /etc/shadow dumping
    assert fc.techniques[0].id == "T1003.008"
    assert fc.level in {"high", "critical", "medium"}
    assert any(e.sensor in {"auditd", "sysmon_linux"} for e in fc.telemetry)
    # command classification on Linux
    assert forecast(command="cat /etc/shadow", platform="linux").techniques[0].id == "T1003.008"
    # loud vs quiet on Linux
    assert forecast("T1070.002", platform="linux").level in {"high", "critical"}  # clear /var/log
    assert forecast(command="whoami", platform="linux").level == "info"


def test_linux_and_windows_packs_are_distinct():
    from veroxlib.foresight.knowledge import load_knowledge
    win = set(load_knowledge(platform="windows").all_technique_ids())
    lnx = set(load_knowledge(platform="linux").all_technique_ids())
    assert "T1003.001" in win and "T1003.001" not in lnx
    assert "T1003.008" in lnx and "T1003.008" not in win
    assert len(lnx) >= 15


def test_every_technique_forecasts_cleanly():
    from veroxlib.foresight.knowledge import load_knowledge
    k = load_knowledge()
    ids = k.all_technique_ids()
    assert len(ids) >= 45, f"expected >=45 techniques, got {len(ids)}"
    tactics = set()
    for tid in ids:
        fc = forecast(tid)
        assert 0 <= fc.score <= 100
        assert fc.level in {"critical", "high", "medium", "low", "info"}
        assert fc.techniques and fc.techniques[0].id == tid
        assert fc.telemetry or fc.techniques[0].id in {"T1134", "T1113", "T1055"}  # API-only may have no event-id telemetry
        tactics.add(fc.techniques[0].tactic)
    # broad tactic coverage
    assert {"credential-access", "persistence", "execution", "lateral-movement",
            "defense-evasion", "discovery", "impact"} <= tactics


def test_impact_and_crediental_dumping_are_loud():
    assert forecast("T1490").level in {"high", "critical"}   # inhibit recovery
    assert forecast("T1003.006").level in {"high", "critical"}  # DCSync
    assert forecast("T1486").level in {"high", "critical"}   # ransomware
