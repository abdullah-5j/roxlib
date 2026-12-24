"""Operator assignments and the engagement handover summary."""

from roxlib import Engagement


def _engagement(tmp_path):
    wd = str(tmp_path / "eng")
    return Engagement.create("Phoenix", client="ACME", operator="abdullah",
                             scope=["*.acme.test"], workdir=wd), wd


def test_assignments_persist_and_log(tmp_path):
    eng, wd = _engagement(tmp_path)
    f = eng.add_finding("Weak TLS", severity="high", affected="web")
    c = eng.register_cleanup("added account", change_type="account")
    eng.assign_finding(f.id, "sara")
    eng.assign_cleanup(c.id, "omar")

    reopened = Engagement.load(wd)
    assert reopened.findings.get(f.id).assignee == "sara"
    assert reopened.cleanup.get(c.id).assignee == "omar"
    actions = [e.action for e in eng.ledger.entries()]
    assert "finding_assigned" in actions and "cleanup_assigned" in actions
    assert eng.verify() is True


def test_set_operator_changes_lead_and_logs(tmp_path):
    eng, wd = _engagement(tmp_path)
    eng.set_operator("sara")
    assert eng.operator == "sara"
    assert Engagement.load(wd).operator == "sara"
    assert "operator_changed" in [e.action for e in eng.ledger.entries()]


def test_handover_groups_by_assignee_and_flags_unassigned(tmp_path):
    eng, _ = _engagement(tmp_path)
    a = eng.add_finding("Assigned issue", severity="critical", affected="dc01")
    eng.add_finding("Orphan issue", severity="high", affected="api")   # unassigned
    eng.assign_finding(a.id, "sara")
    c = eng.register_cleanup("revert GPO", change_type="config")
    eng.assign_cleanup(c.id, "omar")

    data = eng.handover_data()
    assert data["open_findings"]["total"] == 2
    assert "sara" in data["open_findings"]["by_assignee"]
    assert "(unassigned)" in data["open_findings"]["by_assignee"]
    assert data["unassigned"]["findings"] == 1
    assert data["outstanding_cleanup"]["total"] == 1
    assert "omar" in data["outstanding_cleanup"]["by_assignee"]


def test_handover_text_shows_stop_and_owners(tmp_path):
    eng, _ = _engagement(tmp_path)
    f = eng.add_finding("RCE", severity="critical", affected="host")
    eng.assign_finding(f.id, "sara")
    eng.emergency_stop(reason="client paused")
    text = eng.handover()
    assert "ENGAGEMENT HANDOVER" in text
    assert "EMERGENCY STOP IS ACTIVE" in text
    assert "sara" in text and "RCE" in text


def test_handover_excludes_resolved_work(tmp_path):
    eng, _ = _engagement(tmp_path)
    f = eng.add_finding("Fixed issue", severity="low", affected="x")
    eng.retest_finding(f.id, "remediated")          # no longer open
    c = eng.register_cleanup("temp file", change_type="file")
    eng.cleanup.restore(c.id)                        # no longer outstanding
    data = eng.handover_data()
    assert data["open_findings"]["total"] == 0
    assert data["outstanding_cleanup"]["total"] == 0


def test_handover_redaction(tmp_path):
    eng, _ = _engagement(tmp_path)
    f = eng.add_finding("Creds for bob@acme.test", severity="high", affected="api")
    eng.assign_finding(f.id, "sara")
    assert "bob@acme.test" in eng.handover(redact=False)
    assert "bob@acme.test" not in eng.handover(redact=True)
