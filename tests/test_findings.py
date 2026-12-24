"""Finding store: add, dedup, severity/status, retest, persistence."""

import pytest

from roxlib.exceptions import FindingError
from roxlib.findings import FindingStatus, FindingStore, Severity


def _store(tmp_path):
    return FindingStore(path=str(tmp_path / "findings.jsonl"), engagement_id="E1")


def test_add_defaults_and_validation(tmp_path):
    s = _store(tmp_path)
    f = s.add("Excessive permissions", severity="high", affected="dc01")
    assert f.severity == "high" and f.status == FindingStatus.OPEN.value and f.occurrences == 1
    with pytest.raises(FindingError):
        s.add("")                                         # no title
    with pytest.raises(FindingError):
        s.add("x", severity="catastrophic")              # bad severity
    with pytest.raises(FindingError):
        s.add("x", status="invented")                    # bad status


def test_duplicate_is_merged_not_duplicated(tmp_path):
    s = _store(tmp_path)
    a = s.add("SQL injection", affected="api.acme.test", evidence_ids=["ev1"])
    b = s.add("  sql   INJECTION ", affected="api.acme.test", evidence_ids=["ev2"])  # same, normalised
    assert b.id == a.id                                   # merged into the first
    assert b.occurrences == 2
    assert set(b.evidence_ids) == {"ev1", "ev2"}
    assert len(s) == 1


def test_dedup_can_be_disabled(tmp_path):
    s = _store(tmp_path)
    s.add("Weak TLS", affected="web")
    s.add("Weak TLS", affected="web", dedup=False)
    assert len(s) == 2


def test_status_change_and_list_sort_by_severity(tmp_path):
    s = _store(tmp_path)
    s.add("low issue", severity="low", affected="a")
    crit = s.add("crit issue", severity="critical", affected="b")
    s.set_status(crit.id, FindingStatus.CONFIRMED.value, by="op1")
    ordered = s.list()
    assert ordered[0].severity == "critical"             # most severe first
    assert s.get(crit.id).status == FindingStatus.CONFIRMED.value


def test_list_filters(tmp_path):
    s = _store(tmp_path)
    s.add("a", severity="high", affected="1")
    s.add("b", severity="low", affected="2")
    assert len(s.list(severity="high")) == 1
    assert len(s.list(status=FindingStatus.OPEN.value)) == 2


def test_retest_updates_status(tmp_path):
    s = _store(tmp_path)
    f = s.add("RCE", severity="critical", affected="host")
    s.retest(f.id, "still_vulnerable", by="op1")
    assert s.get(f.id).status == FindingStatus.CONFIRMED.value
    s.retest(f.id, "remediated", by="op2", note="patched")
    got = s.get(f.id)
    assert got.status == FindingStatus.REMEDIATED.value
    assert len(got.retests) == 2 and got.retests[-1].outcome == "remediated"
    with pytest.raises(FindingError):
        s.retest(f.id, "maybe")                           # bad outcome


def test_link_evidence_dedups_links(tmp_path):
    s = _store(tmp_path)
    f = s.add("issue", affected="x")
    s.link_evidence(f.id, "ev1")
    s.link_evidence(f.id, "ev1")                          # idempotent
    assert s.get(f.id).evidence_ids == ["ev1"]


def test_summary_counts(tmp_path):
    s = _store(tmp_path)
    s.add("a", severity="critical", affected="1")
    b = s.add("b", severity="low", affected="2")
    s.set_status(b.id, FindingStatus.REMEDIATED.value)
    summ = s.summary()
    assert summ["total"] == 2 and summ["open"] == 1       # remediated is not open
    assert summ["by_severity"]["critical"] == 1
    assert summ["by_status"]["remediated"] == 1


def test_persistence_and_prefix_lookup(tmp_path):
    s = _store(tmp_path)
    f = s.add("persist", severity="high", affected="h", cvss=7.5, cwe="CWE-284")
    reopened = FindingStore(path=str(tmp_path / "findings.jsonl"), engagement_id="E1")
    got = reopened.get(f.id[:12])                         # prefix lookup
    assert got.cvss == 7.5 and got.cwe == "CWE-284" and got.severity == "high"


def test_severity_rank():
    assert Severity.CRITICAL.rank > Severity.HIGH.rank > Severity.INFO.rank
