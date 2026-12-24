# Reporting

Turn the engagement record — authorization, findings, evidence, cleanup and
ledger — into a deliverable.

```python
md = eng.report(fmt="markdown", audience="executive")
eng.export_report("phoenix-technical.html", audience="technical", redact=True)
```

## Audiences

- **executive** — posture at a glance: engagement meta, severity counts, the
  critical/high findings by title, and cleanup closure state. No hashes, no raw
  technical detail, no ledger section.
- **technical** — the full record: every finding with description, recommendation,
  CVSS/CWE and evidence links; the evidence inventory (id, filename,
  classification, size, SHA-256); cleanup items; authorization; and ledger
  integrity.

## Formats

`json`, `markdown`, `html` (self-contained, styled). `export_report(path)` infers
the format from the file extension (`.json`, `.md`, `.html`) when `fmt` is
omitted.

## Redaction

`redact=True` runs free text (descriptions, recommendations, notes, reasons)
through the secret/PII redactor. Evidence blobs are never embedded — reports carry
only metadata.

## Accountability

`export_report(...)` records a `report_exported` entry in the ledger (audience,
format, whether redacted, and the filename). `report(...)` renders in memory and
records nothing.
