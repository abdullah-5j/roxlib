# Cleanup accountability

Register every authorized temporary change you make during an engagement. The
engagement stays **open** until each mandatory change is reversed/verified or
explicitly waived — this is the closure gate.

```python
item = eng.register_cleanup("added svc-test account", change_type="account",
                            target="svc-test")      # mandatory by default
eng.cleanup.restore(item.id, by="abdullah")         # change reversed
```

`change_type` is one of `account`, `file`, `config`, `service`, `artifact`,
`registry`, `other`.

## Lifecycle

```
pending ──restore──▶ restored ──verify──▶ verified
   └────────────────── waive (reason) ──────────────▶ waived
```

- **restored** closes the item unless it was registered with
  `verify_required=True`, in which case it stays outstanding until **verified**.
- **waived** records an explicitly accepted residual change (a reason is
  required).
- `mandatory=False` items never block closure.

Every transition is mirrored to the ledger (`cleanup_registered`,
`cleanup_restored`, `cleanup_verified`, `cleanup_waived`, `cleanup_assigned`).

## The closure gate

```python
eng.close()
# EngagementError: cannot close: 1 mandatory cleanup item(s) outstanding (dafc9cc1). ...
```

`eng.cleanup.summary()` and `eng.cleanup.format_summary()` give the
`ENGAGEMENT CLEANUP SUMMARY` block with the closure state (`BLOCKED` / `CLEAR`).
Force-closing despite outstanding items requires an explicit reason and records
`engagement_closed_with_exceptions`:

```python
eng.close(force=True, reason="client accepted residual agent")
```

Items can be referenced by a unique id prefix (the short id printed by the CLI).
