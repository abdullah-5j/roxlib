"""Regression: missing/empty ledgers must not verify as intact; malformed records
must be reported (with a line number), not silently skipped."""

from roxlib import Engagement
from roxlib.ledger import LedgerState, OperationLedger


def test_missing_ledger_is_not_intact(tmp_path):
    led = OperationLedger(str(tmp_path / "nope.jsonl"))
    r = led.verify_detailed()
    assert r.state is LedgerState.MISSING and r.ok is False
    assert led.verify() is False


def test_empty_ledger_is_not_intact(tmp_path):
    p = tmp_path / "empty.jsonl"
    p.write_text("", encoding="utf-8")
    assert OperationLedger(str(p)).verify_detailed().state is LedgerState.EMPTY
    assert OperationLedger(str(p)).verify() is False


def test_malformed_record_reported_with_line(tmp_path):
    p = tmp_path / "bad.jsonl"
    p.write_text("not json at all\n", encoding="utf-8")
    r = OperationLedger(str(p)).verify_detailed()
    assert r.state is LedgerState.MALFORMED and r.bad_line == 1


def test_tamper_breaks_chain_with_location(tmp_path):
    wd = tmp_path / "eng"
    eng = Engagement.create("X", scope=["x.com"], workdir=str(wd))
    eng.forecast("T1003.001")
    eng.record_operation("op2")
    led_path = wd / "operations.jsonl"
    lines = led_path.read_text(encoding="utf-8").splitlines()
    lines[0] = lines[0].replace('"score": 59', '"score": 1') if '"score": 59' in lines[0] else lines[0].replace("foresight", "tampered")
    led_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    r = OperationLedger(str(led_path)).verify_detailed()
    assert r.state is LedgerState.INCONSISTENT and r.bad_line == 1


def test_verify_reads_from_disk_not_memory(tmp_path):
    # A ledger object whose file is corrupted after load must still report the corruption.
    p = tmp_path / "ops.jsonl"
    led = OperationLedger(str(p))
    led.record_event(action="operation", note="a")
    assert led.verify() is True
    p.write_text("garbage\n" + p.read_text(encoding="utf-8"), encoding="utf-8")
    assert led.verify() is False  # re-reads disk, sees the injected bad line
