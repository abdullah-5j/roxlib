"""Reporting: formats, audiences, redaction, and export logging."""

import json

import pytest

from roxlib import Engagement


def _engagement(tmp_path):
    wd = str(tmp_path / "eng")
    eng = Engagement.create("Phoenix", client="ACME", operator="abdullah",
                            scope=["*.acme.test"], workdir=wd)
    p = tmp_path / "shot.png"
    p.write_bytes(b"img")
    ev = eng.add_evidence(str(p), description="admin panel", classification="confidential")
    f = eng.add_finding("Creds in config bob@acme.test password=hunter2",
                        severity="critical", affected="api.acme.test",
                        description="Password in plaintext: password=hunter2",
                        recommendation="rotate and use a vault")
    eng.link_evidence(f.id, ev.id)
    eng.register_cleanup("added svc-test account", change_type="account")
    return eng


def test_all_formats_and_audiences_render(tmp_path):
    eng = _engagement(tmp_path)
    for fmt in ("json", "markdown", "html"):
        for aud in ("executive", "technical"):
            out = eng.report(fmt=fmt, audience=aud)
            assert out and isinstance(out, str)


def test_bad_format_and_audience_rejected(tmp_path):
    eng = _engagement(tmp_path)
    with pytest.raises(ValueError):
        eng.report(fmt="pdf")
    with pytest.raises(ValueError):
        eng.report(audience="marketing")


def test_executive_json_hides_hashes_and_ledger(tmp_path):
    eng = _engagement(tmp_path)
    data = json.loads(eng.report(fmt="json", audience="executive"))
    assert "ledger" not in data and "evidence" not in data
    assert "notable" in data["findings"]
    # technical includes them
    tech = json.loads(eng.report(fmt="json", audience="technical"))
    assert "ledger" in tech and "evidence" in tech


def test_technical_markdown_has_sections_and_evidence(tmp_path):
    eng = _engagement(tmp_path)
    md = eng.report(fmt="markdown", audience="technical")
    for heading in ("## Findings", "## Evidence", "## Cleanup", "## Authorization & scope"):
        assert heading in md
    assert "CRITICAL" in md


def test_redaction_scrubs_free_text(tmp_path):
    eng = _engagement(tmp_path)
    clean = eng.report(fmt="markdown", audience="technical", redact=False)
    red = eng.report(fmt="markdown", audience="technical", redact=True)
    assert "hunter2" in clean and "bob@acme.test" in clean
    assert "hunter2" not in red and "bob@acme.test" not in red
    assert "REDACTED" in red


def test_export_infers_format_and_logs(tmp_path):
    eng = _engagement(tmp_path)
    out = eng.export_report(str(tmp_path / "report.html"), audience="executive")
    assert out.endswith(".html")
    assert "<!DOCTYPE html>" in open(out, encoding="utf-8").read()
    assert "report_exported" in [e.action for e in eng.ledger.entries()]
    assert eng.verify() is True
