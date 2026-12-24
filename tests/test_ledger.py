from veroxlib import forecast
from veroxlib.ledger import OperationLedger


def test_record_and_verify(tmp_path):
    path = str(tmp_path / "ops.jsonl")
    led = OperationLedger(path)
    led.record(forecast("T1003.001"), actor="tester", note="dump attempt")
    led.record(forecast("T1070.001"), actor="tester")
    assert len(led.entries()) == 2
    assert led.verify() is True
    # reloading from disk preserves the chain
    assert OperationLedger(path).verify() is True


def test_hash_chain_links(tmp_path):
    path = str(tmp_path / "ops.jsonl")
    led = OperationLedger(path)
    r1 = led.record(forecast("T1016"))
    r2 = led.record(forecast("T1082"))
    assert r2.prev_hash == r1.hash
    assert r1.hash and r2.hash


def test_tamper_is_detected(tmp_path):
    path = tmp_path / "ops.jsonl"
    led = OperationLedger(str(path))
    led.record(forecast("T1003.001"))
    led.record(forecast("T1070.001"))
    # Alter the first record's content on disk.
    lines = path.read_text(encoding="utf-8").splitlines()
    lines[0] = lines[0].replace('"score": 59', '"score": 1') if '"score": 59' in lines[0] else lines[0].replace("credential", "benign")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert OperationLedger(str(path)).verify() is False
