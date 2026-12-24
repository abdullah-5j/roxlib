"""Targeted tests for less-exercised branches (classification, report detail,
store error paths)."""

import pytest

from roxlib import Engagement, forecast
from roxlib.cleanup import CleanupTracker
from roxlib.evidence import EvidenceVault
from roxlib.exceptions import CleanupError, EvidenceError, FindingError
from roxlib.findings import FindingStore


def test_forecast_from_commands_classifies():
    # exercises the command-classification path for several modeled commands
    for cmd in ("reg save hklm\\sam out.hiv", "wevtutil cl Security", "whoami /priv"):
        fc = forecast(command=cmd)
        assert fc.action and isinstance(fc.score, int)
    # an unmodeled command is honestly unknown, not a fake INFO 0
    assert forecast(command="please frobnicate the gadget").unknown is True


def test_report_detail_branches(tmp_path):
    wd = str(tmp_path / "eng")
    eng = Engagement.create("P", client="C", operator="op", scope=["*.acme.test"], workdir=wd)
    p = tmp_path / "e.txt"
    p.write_bytes(b"x")
    ev = eng.add_evidence(str(p), description="d")
    f = eng.add_finding("SQLi", severity="critical", affected="api.acme.test",
                        description="injectable", recommendation="parameterize",
                        cvss=9.1, cwe="CWE-89")
    eng.link_evidence(f.id, ev.id)
    eng.retest_finding(f.id, "still_vulnerable", by="op")
    md = eng.report(fmt="markdown", audience="technical")
    assert "CVSS: 9.1" in md and "CWE-89" in md and "Last retest" in md
    html = eng.report(fmt="html", audience="technical")
    assert "CVSS 9.1" in html and "CWE-89" in html
    exec_html = eng.report(fmt="html", audience="executive")
    assert "SQLi" in exec_html


def test_store_corruption_detected(tmp_path):
    (tmp_path / "findings.jsonl").write_text("not json\n", encoding="utf-8")
    with pytest.raises(FindingError):
        FindingStore(path=str(tmp_path / "findings.jsonl"))
    (tmp_path / "cleanup.jsonl").write_text("not json\n", encoding="utf-8")
    with pytest.raises(CleanupError):
        CleanupTracker(path=str(tmp_path / "cleanup.jsonl"))


def test_vault_export_missing_blob_errors(tmp_path):
    v = EvidenceVault(root=str(tmp_path / "vault"))
    p = tmp_path / "a.bin"
    p.write_bytes(b"data")
    ev = v.add(str(p))
    (tmp_path / "vault" / ev.stored_path).unlink()
    with pytest.raises(EvidenceError):
        v.export_file(ev.id, str(tmp_path / "out.bin"))


def test_unknown_id_lookups_raise(tmp_path):
    v = EvidenceVault(root=str(tmp_path / "vault"))
    with pytest.raises(EvidenceError):
        v.get("deadbeef")
    s = FindingStore(path=str(tmp_path / "f.jsonl"))
    with pytest.raises(FindingError):
        s.get("deadbeef")
    t = CleanupTracker(path=str(tmp_path / "c.jsonl"))
    with pytest.raises(CleanupError):
        t.get("deadbeef")
