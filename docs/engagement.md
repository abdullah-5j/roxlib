# Engagement

The `Engagement` is the spine: it ties authorization, the ledger, evidence,
findings, cleanup, reporting and handover to one working directory.

## Create / load

```python
from roxlib import Engagement

eng = Engagement.create("Phoenix", client="ACME", operator="abdullah",
                        scope=["*.acme.test"], workdir="./phoenix")
same = Engagement.load("./phoenix")
```

`create()` refuses to initialise over an existing engagement unless
`overwrite=True`. Each engagement has a permanent `engagement_id` (distinct from
the per-process `run_id` session id); the manifest is written atomically and a
newer manifest schema is refused on load.

## Operating

```python
eng.authorize("api.acme.test")                 # ScopeError if not allowed
fc = eng.forecast("T1003.001")                  # OPSEC pre-flight, recorded
eng.record_operation("ran recon", target="api.acme.test")
```

## The operation ledger

`eng.ledger` is an **append-only**, hash-chained JSONL log — each record is a line
appended under an OS-level lock, not an atomically rewritten file. Before every
append the existing chain is read and validated under that lock; if the file is
unreadable, torn, malformed, or its chain is broken, the append is **refused** with
a `LedgerError` and nothing is written (a damaged ledger is never treated as a new
chain, and never silently repaired or truncated). If the final on-disk record lacks
a trailing newline, the next record is safely delimited so two JSON objects can
never share a line.

Durability is **best-effort**: each append is flushed and then `fsync`-ed, but if
that `fsync` cannot be confirmed, `record()`/`record_event()` raise
`LedgerDurabilityError` (a subclass of `LedgerError`, exposed via
`roxlib.exceptions`). The write and flush returned, so the row **may** be present
on reopen, but its durability across a crash or device error is **unconfirmed**
(`exc.synced is False`, `exc.record` is the attempted row, and `exc.__cause__` is
the underlying `OSError`). A successful `verify()` only confirms that the
*readable* on-disk contents form an intact chain — it is not proof that the bytes
reached stable storage. Reopen and reconcile rather than blindly re-appending.
roxlib does not promise the row survives a real power loss, nor that it is always
absent after a device error.

This differs from the rest of the engagement’s persistence: the **manifest** is
written to a temp file and **atomically replaced** (`os.replace`), and the state
stores (findings, cleanup, evidence index) are atomically replaced **and** `fsync`-ed.
Only the ledger is append-with-best-effort-sync.

`eng.verify()` returns True only when the chain is intact (`VERIFIED`);
`eng.verify_detailed()` returns a structured result whose `state` is one of
`VERIFIED`, `MISSING`, `EMPTY`, `MALFORMED`, `INCONSISTENT`, `UNREADABLE`. Records
carry the engagement id, so a ledger opened under a different engagement is flagged
`INCONSISTENT`.

## Closing

```python
eng.close()                     # refused (EngagementError) if mandatory cleanup is outstanding
eng.close(force=True, reason="client accepted residual")   # records an exception
```

See [cleanup](cleanup.md) for the closure gate.

## Summary

```python
eng.summary()   # dict: status, operations, ledger_status, scope sizes,
                #       cleanup {...}, findings {...}, closed_at
```
