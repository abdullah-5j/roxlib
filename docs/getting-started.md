# Getting started

## Install

```bash
pip install roxlib                 # core, zero runtime dependencies
pip install "roxlib[sigma]"        # + SigmaHQ ruleset matching (pyyaml)
pip install "roxlib[vault]"        # + at-rest evidence encryption (cryptography)
pip install "roxlib[attack]"       # + live MITRE ATT&CK pull
```

Python 3.9+ is supported on Linux, Windows and macOS.

## A five-minute tour

```python
from roxlib import Engagement

# 1. Authorize — assets, exclusions, expiry; disk is the source of truth.
eng = Engagement.create(
    "Project Phoenix", client="Example Corp", operator="abdullah",
    scope=["*.example.com", "10.0.0.0/8"],
    exclusions=["vpn.example.com"],
    expires="2026-12-31",
    workdir="./phoenix",
)

# 2. Check scope before you act (raises ScopeError if out of scope / stopped / expired).
eng.authorize("api.example.com")

# 3. OPSEC pre-flight: how loud is a planned action? (also recorded to the ledger)
fc = eng.forecast("T1003.001")
print(fc.level, fc.score)

# 4. Capture evidence, record a finding, and link them.
ev = eng.add_evidence("screenshot.png", description="admin panel",
                      classification="confidential")
f = eng.add_finding("Excessive privileges", severity="high", affected="dc01")
eng.link_evidence(f.id, ev.id)

# 5. Track a temporary change so the engagement can't be closed until it's reversed.
item = eng.register_cleanup("added svc-test account", change_type="account")
eng.cleanup.restore(item.id, by="abdullah")

# 6. Produce a deliverable and verify the record is intact.
eng.export_report("phoenix-technical.html", audience="technical")
print(eng.verify())            # operation-ledger hash chain intact
```

## What gets written

Everything lives under `workdir/`, and nothing leaves the machine:

```
phoenix/
  engagement.json      # manifest (authorization, metadata), atomically written
  operations.jsonl     # hash-chained, tamper-evident operation ledger
  evidence/            # evidence index + stored blobs
  findings.jsonl       # findings
  cleanup.jsonl        # cleanup items
```

Next: [the engagement lifecycle](engagement.md).
