from veroxlib.foresight.classify import classify_command, looks_like_technique
from veroxlib.foresight.knowledge import load_knowledge


def test_looks_like_technique():
    assert looks_like_technique("T1003.001")
    assert looks_like_technique("T1016")
    assert not looks_like_technique("reg save")
    assert not looks_like_technique("")


def test_classify_known_commands():
    k = load_knowledge()
    assert "T1003.001" in classify_command("rundll32 comsvcs.dll, MiniDump 1 out full", k)
    assert "T1053.005" in classify_command("schtasks /create /tn x /tr calc", k)
    assert "T1136.001" in classify_command("net user hacker Pass123 /add", k)
    assert "T1059.001" in classify_command("powershell -enc ZQ==", k)


def test_classify_needs_behavior_not_just_a_keyword():
    k = load_knowledge()
    # Mentioning "schtasks" without the /create behavior must NOT classify.
    assert "T1053.005" not in classify_command("please document the schtasks feature", k)
    assert classify_command("hello world", k) == []


def test_classify_can_return_multiple():
    k = load_knowledge()
    hits = classify_command("net view && systeminfo", k)
    assert "T1018" in hits and "T1082" in hits
