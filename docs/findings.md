# Findings

Track findings with severity and a status lifecycle, link them to evidence, and
record retests. Repeat reports of the same issue are merged, not duplicated.

```python
f = eng.add_finding("Excessive privileges", severity="high", affected="dc01",
                    description="...", recommendation="apply least privilege",
                    cvss=7.1, cwe="CWE-269", tags=["ad"])
```

- **Severity**: `info`, `low`, `medium`, `high`, `critical` (ranked; lists sort
  most-severe first).
- **Status**: `open` → `confirmed` → `remediated`, plus `accepted_risk` and
  `false_positive`. `open` and `confirmed` count as still-open.

## Deduplication

By default, adding a finding with the same normalised **title + affected asset**
merges into the existing one: `occurrences` is incremented and evidence links are
combined, instead of creating a duplicate. Pass `dedup=False` to force a separate
finding.

## Evidence links

```python
eng.link_evidence(f.id, ev.id)    # validates the evidence, links both sides
```

The link is recorded on the finding (`evidence_ids`) and on the evidence record
(`finding_ids`).

## Retests

```python
eng.retest_finding(f.id, "remediated", by="abdullah")   # -> status remediated
eng.retest_finding(f.id, "still_vulnerable")            # -> status confirmed
```

Outcomes are `remediated`, `still_vulnerable`, `not_tested`; each is appended as a
timestamped `RetestResult`.

## Status & assignment

```python
eng.findings.set_status(f.id, "accepted_risk")
eng.assign_finding(f.id, "sara")
eng.findings.summary()   # totals, open count, counts by severity and status
```

Every change is mirrored to the ledger. Findings can be referenced by id prefix.
