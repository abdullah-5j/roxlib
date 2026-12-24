import pytest

from veroxlib.exceptions import KnowledgeError, UnknownTechnique
from veroxlib.foresight.knowledge import load_knowledge


def test_pack_loads_and_has_techniques():
    k = load_knowledge()
    assert k.version  # pack data version is set
    ids = k.all_technique_ids()
    assert len(ids) >= 45
    assert "T1003.001" in ids


def test_components_expand_to_sensor_events():
    k = load_knowledge()
    events = k.telemetry_for_components(["process_access", "file_creation"])
    pairs = {(e.sensor, e.event_id) for e in events}
    assert ("sysmon", 10) in pairs  # Process Access
    assert ("sysmon", 11) in pairs  # File Creation


def test_indicators_and_alternatives():
    k = load_knowledge()
    inds = k.indicators_for("T1003.001")
    assert any(i.id == "lsass_handle" and i.loudness == "high" for i in inds)
    alts = k.alternatives_for("T1003.001")
    assert alts and all(a.expected_delta <= 0 for a in alts)


def test_unknown_technique_raises():
    with pytest.raises(UnknownTechnique):
        load_knowledge().technique_raw("T0000")


def test_bad_pack_path_raises(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(KnowledgeError):
        load_knowledge(str(bad))


def test_seed_rules_present():
    assert len(load_knowledge().seed_rules()) >= 15


def test_telemetry_helpers():
    from veroxlib.foresight.telemetry import telemetry_for_components, telemetry_for_technique
    k = load_knowledge()
    ev = telemetry_for_technique("T1003.001", k)
    assert any(e.event_id == 10 for e in ev)
    ev2 = telemetry_for_components(["file_creation"], k)
    assert ev2 and ev2[0].event_id == 11
