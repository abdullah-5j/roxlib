# Migrations & compatibility

## Supported platforms

Python 3.9–3.13 on Linux, Windows and macOS. The full range is tested on Linux in
CI, and the endpoints (3.11, 3.13) are also tested on Windows and macOS.

## Versioning

roxlib follows semantic versioning. Pre-1.0, minor versions may add features and
refine behaviour; patch versions are fixes and docs. The package version, the
GitHub tag and the distribution metadata are kept in step.

## On-disk formats

Each subsystem's files are forward-looking:

- **Engagement manifest** (`engagement.json`) carries `manifest_schema`. A newer
  schema than the installed roxlib understands is refused on load rather than
  misread.
- **Authorization** serialization carries `schema_version`. The legacy
  testing-window *string* form is migrated to the structured form automatically on
  load; a newer schema is refused.
- **Operation ledger** (`operations.jsonl`) is append-only. The `engagement_id`
  field is excluded from the hash payload, so ledgers written by older versions
  still verify.
- **Evidence / findings / cleanup** records read missing fields with safe
  defaults, so files written by an older version load under a newer one.

## Upgrading

Upgrading roxlib does not rewrite your engagement directories. Formats are read
with defaults and migrated on load; the file is only rewritten when you next
change it. Keep backups of engagement directories as you would any audit record.
