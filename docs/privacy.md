# Privacy & security

## Offline by default

Importing roxlib opens no sockets and configures no logging. No subsystem makes a
network call. The only component that reaches the network is the optional
`[attack]` extra (a live MITRE ATT&CK pull), and only when you explicitly invoke
it. Everything else — the ledger, evidence, findings, cleanup, reporting,
handover — is local files under the engagement's working directory.

## No unsolicited collection

roxlib never scans your machine, reads your shell history, or harvests files.
Evidence is only what you explicitly add; findings and cleanup items are only what
you record.

## Sensitive data

- **Classification** on every evidence item (`public` … `secret`) travels with it
  into reports.
- **Redaction** (`redact=True` on reports and `export_file`) scrubs common
  secrets and PII (keys, tokens, passwords, emails, private-key blocks) from free
  text. It is a best-effort safety net, not a guarantee — review redacted output.
- **Optional encryption** (`roxlib[vault]`) encrypts evidence blobs at rest with an
  operator-held key. roxlib does not store your key; keep it out of the engagement
  directory and out of version control.

## Integrity, not secrecy

The operation ledger is a SHA-256 hash chain: it makes tampering with recorded
operations *evident*, but it is not a signature and does not encrypt the log or
prove the file still exists. Treat the engagement directory as sensitive and store
it accordingly.

## Authorized use only

roxlib is for authorized engagements. It is administrative and advisory — it
performs no exploitation, credential attacks, persistence, or detection evasion.

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md) in the repository root.
