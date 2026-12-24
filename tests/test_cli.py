import json

from veroxlib import cli


def test_cli_forecast_text(capsys):
    assert cli.main(["forecast", "T1003.001"]) == 0
    out = capsys.readouterr().out
    assert "Verox Foresight" in out and "Detectability:" in out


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
