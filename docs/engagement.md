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

`eng.ledger` is a hash-chained, fsync-durable JSONL log. `eng.verify()` returns
True only when the chain is intact (`VERIFIED`); `eng.verify_detailed()` returns a
structured result whose `state` is one of `VERIFIED`, `MISSING`, `EMPTY`,
`MALFORMED`, `INCONSISTENT`, `UNREADABLE`. Records carry the engagement id, so a
ledger opened under a different engagement is flagged `INCONSISTENT`.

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
