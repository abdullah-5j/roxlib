# Architecture

roxlib is a set of small, offline, file-backed subsystems tied together by one
object: the `Engagement`. Each subsystem owns a file under the engagement's
working directory and can be used on its own.

```
Engagement (engagement.py)            manifest: engagement.json
├── Authorization  (authorization.py)  scope, exclusions, expiry, windows, e-stop
├── OperationLedger (ledger/)          operations.jsonl — hash-chained
├── EvidenceVault   (evidence/)        evidence/ — index + blobs
├── FindingStore    (findings/)        findings.jsonl
├── CleanupTracker  (cleanup/)         cleanup.jsonl
├── reporting/                         renders deliverables (no state of its own)
├── collaboration/                     handover summary (no state of its own)
└── foresight/ + kb.py                 detection forecast (read-only knowledge)
```

## Principles

- **Offline-first.** No subsystem opens a socket. The optional `[attack]` extra is
  the only thing that reaches the network, and only when you call it.
- **Disk is the source of truth.** Authorization decisions re-read the manifest at
  decision time, so an emergency stop in one process is honoured by another.
- **Append-only, then atomic rewrite.** Logs are appended with `flush`+`fsync`;
  status changes rewrite the whole file to a `.tmp` and `os.replace` it (atomic on
  POSIX and Windows).
- **Tamper-evidence, not secrecy.** The ledger is a SHA-256 hash chain: each record
  binds the previous record's hash. Editing or dropping a record breaks the chain.
  This detects tampering with the file's contents; it is not a signature and does
  not prove the file still exists.
- **Accountability by default.** Evidence capture, findings, cleanup transitions,
  assignments, closure and report export all append an entry to the ledger.
- **Honest unknowns.** Foresight reports an explicit *unknown* rather than a
  fabricated score when nothing matches.

## Typed errors

Everything derives from `RoxError`: `ScopeError`, `AuthorizationError`,
`EngagementError`, `LedgerError`, `EvidenceError`, `CleanupError`,
`FindingError`, `DependencyError`. Catch `RoxError` to catch them all.
