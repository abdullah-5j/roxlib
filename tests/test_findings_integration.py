"""Findings wired into the engagement: ledger events, evidence links, summary."""

from roxlib import Engagement
from roxlib.findings import FindingStatus


def _evidence(tmp_path, name="shot.png", data=b"img"):
    p = tmp_path / name
    p.write_bytes(data)
    return str(p)


def test_add_finding_is_logged_and_in_summary(tmp_path):
    wd = str(tmp_path / "eng")
    eng = Engagement.create("X", scope=["x.com"], operator="op1", workdir=wd)
    eng.add_finding("Excessive permissions", severity="high", affected="dc01")
    assert "finding_added" in [e.action for e in eng.ledger.entries()]
    s = eng.summary()
    assert s["findings"]["total"] == 1 and s["findings"]["open"] == 1
    assert s["findings"]["by_severity"]["high"] == 1
    assert eng.verify() is True


def test_link_evidence_updates_both_sides(tmp_path):
    wd = str(tmp_path / "eng")
    eng = Engagement.create("X", scope=["x.com"], operator="op1", workdir=wd)
    ev = eng.add_evidence(_evidence(tmp_path), description="panel")
    f = eng.add_finding("Broken auth", severity="critical", affected="api")
    eng.link_evidence(f.id, ev.id)
    # finding knows the evidence, and the evidence knows the finding
    assert ev.id in eng.findings.get(f.id).evidence_ids
    assert f.id in eng.evidence.get(ev.id).finding_ids
    assert "finding_evidence_linked" in [e.action for e in eng.ledger.entries()]


def test_retest_flow_through_engagement(tmp_path):
    wd = str(tmp_path / "eng")
    eng = Engagement.create("X", scope=["x.com"], operator="op1", workdir=wd)
    f = eng.add_finding("RCE", severity="critical", affected="host")
    eng.retest_finding(f.id, "remediated", by="op2")
    assert eng.findings.get(f.id).status == FindingStatus.REMEDIATED.value
    reopened = Engagement.load(wd)
    assert reopened.findings.get(f.id).status == FindingStatus.REMEDIATED.value
    assert reopened.summary()["findings"]["open"] == 0
