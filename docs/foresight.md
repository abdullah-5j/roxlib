# Foresight — OPSEC pre-flight

Foresight estimates how *loud* a planned action is **before** you run it. It maps
a behaviour to the telemetry it emits, predicts which detection rules would fire,
scores detectability explainably, and suggests quieter alternatives. It is
advisory: it executes nothing and generates no evasion payloads.

```python
from roxlib import forecast

fc = forecast("T1003.001")                    # by ATT&CK technique id
fc = forecast(command="reg save hklm\\sam o") # by a modeled command line
print(fc.level, fc.score)                     # e.g. "high 62"
for r in fc.matched_rules:   print(r.level, r.title, r.source)
for a in fc.alternatives:    print(a.option, a.expected_delta)
```

From an engagement, `eng.forecast(...)` also records the forecast to the ledger.

## How the score works

A technique maps to **data components**, which map (via CTID-style sensor
mappings) to concrete Sysmon / Windows Security events; those are matched against
a ruleset to estimate detectability on a 0–100 scale. The score is a *relative
loudness estimate*, not a probability.

## Honest unknowns

If nothing in the knowledge pack matches, the forecast is marked **unknown** —
rendered as `UNKNOWN`, never a fabricated `INFO 0/100`. A genuine quiet technique
*is* reported as a real `INFO 0/100` and is distinct from unknown.

## Rulesets & knowledge

- Bring your own SigmaHQ rules with `forecast(..., ruleset="path/to/rules")`
  (needs the `[sigma]` extra).
- The bundled pack ships with the wheel (Windows and Linux packs). Inspect and
  compare coverage with the `rox kb` command (see the [CLI reference](cli.md)),
  including a live ATT&CK pull via the `[attack]` extra.
