# Collaboration & handover

Assign findings and cleanup to operators, change the lead operator on a shift
change, and produce a handover summary for whoever picks the engagement up next.

```python
eng.assign_finding(f.id, "sara")
eng.assign_cleanup(c.id, "omar")
eng.set_operator("sara")              # new lead operator (persisted, logged)
print(eng.handover())
```

## The handover summary

`eng.handover()` returns a readable block; `eng.handover_data()` returns the same
as a dict. It shows:

- the lead operator and engagement status,
- a prominent warning if an **emergency stop** is active,
- **open findings** grouped by assignee (with `(unassigned)` called out),
- **outstanding cleanup** grouped by owner/assignee,
- how many findings and cleanup items are still **unassigned**,
- ledger status and operation count.

Resolved work (remediated/accepted findings, restored/verified/waived cleanup) is
excluded — the summary is about what the next operator still has to carry. Pass
`redact=True` to scrub secrets/PII from titles and descriptions.

Assignments and operator changes are mirrored to the ledger (`finding_assigned`,
`cleanup_assigned`, `operator_changed`).
