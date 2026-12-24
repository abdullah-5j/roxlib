"""Concurrent writers must not corrupt the hash chain."""

import threading

from roxlib.ledger import LedgerState, OperationLedger


def test_concurrent_writers_keep_chain_intact(tmp_path):
    led = OperationLedger(str(tmp_path / "ops.jsonl"))
    n_threads, per_thread = 8, 10
    barrier = threading.Barrier(n_threads)

    def worker(i):
        barrier.wait()
        for j in range(per_thread):
            led.record_event(action="operation", note=f"t{i}-{j}")

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    r = OperationLedger(str(tmp_path / "ops.jsonl")).verify_detailed()
    assert r.state is LedgerState.VERIFIED
    assert r.records == n_threads * per_thread
