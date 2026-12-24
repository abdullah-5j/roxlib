import json

from roxlib import cli


def test_cli_forecast_text(capsys):
    assert cli.main(["forecast", "T1003.001"]) == 0
    out = capsys.readouterr().out
    assert "Roxlib Foresight" in out and "Detectability:" in out


def test_cli_forecast_json(capsys):
    assert cli.main(["forecast", "T1070.001", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["level"] == "critical"
    assert data["techniques"][0]["id"] == "T1070.001"


def test_cli_forecast_outputs_and_ledger(tmp_path):
    md = tmp_path / "f.md"
    html = tmp_path / "f.html"
    nav = tmp_path / "layer.json"
    ledger = tmp_path / "ops.jsonl"
    rc = cli.main([
        "forecast", "T1003.001", "--json",
        "--out-md", str(md), "--out-html", str(html),
        "--out-navigator", str(nav), "--ledger", str(ledger),
    ])
    assert rc == 0
    assert md.exists() and html.exists()
    assert json.loads(nav.read_text(encoding="utf-8"))["techniques"]
    assert ledger.read_text(encoding="utf-8").strip()


def test_cli_techniques(capsys):
    assert cli.main(["techniques"]) == 0
    out = capsys.readouterr().out
    assert "T1003.001" in out and "techniques" in out


def test_cli_plan_and_verify_ledger(tmp_path, capsys):
    plan = tmp_path / "plan.txt"
    plan.write_text("# comment\nT1003.001\nwevtutil cl Security\nipconfig /all\n", encoding="utf-8")
    ledger = tmp_path / "ops.jsonl"
    assert cli.main(["plan", str(plan), "--ledger", str(ledger)]) == 0
    out = capsys.readouterr().out
    assert "CRITICAL" in out  # the wevtutil line
    assert cli.main(["verify-ledger", str(ledger)]) == 0
    assert "INTACT" in capsys.readouterr().out


def test_cli_no_subcommand_help():
    assert cli.main([]) == 2


def test_cli_kb_coverage_default(capsys):
    assert cli.main(["kb", "coverage"]) == 0
    assert "techniques" in capsys.readouterr().out


def test_cli_kb_sigma_coverage(tmp_path, capsys):
    (tmp_path / "r.yml").write_text(
        "title: t\nid: i\nlevel: high\nlogsource: {category: process_creation}\n"
        "detection: {selection: {CommandLine|contains: x}, condition: selection}\n"
        "tags: [attack.t1003.001]\n", encoding="utf-8")
    assert cli.main(["kb", "coverage", "--ruleset", str(tmp_path)]) == 0
    assert "Sigma coverage" in capsys.readouterr().out


def test_cli_kb_attack_stats_without_extra(capsys):
    # No [attack] extra installed -> graceful failure with exit 2
    assert cli.main(["kb", "attack-stats"]) == 2
    assert "[-]" in capsys.readouterr().out


def test_cli_kb_scaffold_needs_out():
    assert cli.main(["kb", "scaffold"]) == 2


def test_cli_version_exits_zero():
    import pytest
    with pytest.raises(SystemExit) as e:
        cli.main(["--version"])
    assert e.value.code == 0


# -- engagement / subsystem commands -------------------------------------
from roxlib import Engagement  # noqa: E402


def _new(tmp_path):
    wd = str(tmp_path / "eng")
    assert cli.main(["engagement", "new", wd, "--name", "Demo", "--operator", "op1",
                     "--scope", "*.acme.test"]) == 0
    return wd


def test_cli_engagement_lifecycle(tmp_path, capsys):
    wd = _new(tmp_path)
    assert cli.main(["engagement", "show", wd]) == 0
    assert "Demo" in capsys.readouterr().out
    assert cli.main(["engagement", "verify", wd]) == 0
    assert cli.main(["engagement", "stop", wd, "--reason", "pause"]) == 0
    assert cli.main(["engagement", "resume", wd]) == 0
    assert cli.main(["engagement", "close", wd]) == 0


def test_cli_engagement_errors(tmp_path):
    wd = str(tmp_path / "eng")
    assert cli.main(["engagement", "new", wd, "--name", "D", "--scope", "x.com",
                     "--expires", "not-a-date"]) == 2           # invalid timestamp, strict
    assert cli.main(["engagement", "show", str(tmp_path / "nope")]) == 2


def test_cli_evidence(tmp_path):
    wd = _new(tmp_path)
    f = tmp_path / "a.txt"
    f.write_text("data", encoding="utf-8")
    assert cli.main(["evidence", "add", wd, str(f), "--classification", "secret", "--tag", "web"]) == 0
    assert cli.main(["evidence", "list", wd]) == 0
    assert cli.main(["evidence", "add", wd, str(tmp_path / "missing.txt")]) == 2
    eid = Engagement.load(wd).evidence.list()[0].id
    assert cli.main(["evidence", "show", wd, eid[:12]]) == 0
    assert cli.main(["evidence", "verify", wd]) == 0


def test_cli_cleanup_and_close_gate(tmp_path):
    wd = _new(tmp_path)
    assert cli.main(["cleanup", "register", wd, "--description", "acct", "--change-type", "account"]) == 0
    cid = Engagement.load(wd).cleanup.list()[0].id
    assert cli.main(["cleanup", "assign", wd, cid[:12], "--to", "sara"]) == 0
    assert cli.main(["engagement", "close", wd]) == 2            # blocked by pending item
    assert cli.main(["cleanup", "restore", wd, cid[:12]]) == 0
    assert cli.main(["cleanup", "list", wd]) == 0
    assert cli.main(["cleanup", "summary", wd]) == 0
    assert cli.main(["engagement", "close", wd]) == 0            # now clear


def test_cli_cleanup_waive(tmp_path):
    wd = _new(tmp_path)
    cli.main(["cleanup", "register", wd, "--description", "x", "--change-type", "file"])
    cid = Engagement.load(wd).cleanup.list()[0].id
    assert cli.main(["cleanup", "waive", wd, cid[:12]]) == 2     # needs --reason
    assert cli.main(["cleanup", "waive", wd, cid[:12], "--reason", "accepted"]) == 0


def test_cli_findings(tmp_path):
    wd = _new(tmp_path)
    assert cli.main(["finding", "add", wd, "--title", "RCE", "--severity", "critical",
                     "--affected", "h"]) == 0
    fid = Engagement.load(wd).findings.list()[0].id
    f = tmp_path / "e.txt"
    f.write_text("x", encoding="utf-8")
    cli.main(["evidence", "add", wd, str(f)])
    eid = Engagement.load(wd).evidence.list()[0].id
    assert cli.main(["finding", "link", wd, fid[:12], "--evidence", eid[:12]]) == 0
    assert cli.main(["finding", "assign", wd, fid[:12], "--to", "sara"]) == 0
    assert cli.main(["finding", "status", wd, fid[:12], "--status", "confirmed"]) == 0
    assert cli.main(["finding", "retest", wd, fid[:12], "--outcome", "remediated"]) == 0
    assert cli.main(["finding", "show", wd, fid[:12]]) == 0
    assert cli.main(["finding", "list", wd]) == 0
    assert cli.main(["finding", "add", wd]) == 2                 # no title


def test_cli_report_and_handover(tmp_path):
    wd = _new(tmp_path)
    cli.main(["finding", "add", wd, "--title", "Weak TLS", "--severity", "high", "--affected", "web"])
    assert cli.main(["report", wd, "--audience", "executive"]) == 0
    assert cli.main(["report", wd, "--format", "json", "--audience", "technical"]) == 0
    out = tmp_path / "r.html"
    assert cli.main(["report", wd, "--out", str(out)]) == 0 and out.exists()
    assert cli.main(["report", wd, "--format", "bogus"]) == 2
    assert cli.main(["handover", wd]) == 0
    assert cli.main(["handover", wd, "--json", "--redact"]) == 0
