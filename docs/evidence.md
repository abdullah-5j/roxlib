# Evidence vault

A local, offline, accountable store for engagement evidence. Nothing is ever
collected automatically — evidence is only what you explicitly add.

```python
ev = eng.add_evidence("screenshot.png", description="admin panel",
                      classification="confidential", tags=["web", "auth"])
ev.sha256, ev.size, ev.acquired_at, ev.operator
```

`add_evidence` copies the file into the vault, records full provenance, and
appends an `evidence_added` entry to the ledger. (`eng.evidence` is the vault
itself if you want the store API without the ledger entry.)

## Integrity & dedup

- A **streamed SHA-256** is recorded (large files never load whole into memory).
- `eng.evidence.verify(id)` / `verify_all()` recompute from disk and detect tamper
  or a missing blob.
- Identical content is **deduplicated**: the blob is stored once and later adds
  are recorded with `duplicate_of` set.

## Classification, retention, links

- `classification` is one of `public`, `internal`, `confidential`, `secret`.
- `retain_days=N` sets a retention window; `eng.evidence.expired(at=...)` lists
  items past it. roxlib never auto-deletes.
- `eng.evidence.relate_finding(id, finding_id)` links evidence to a finding
  (also done for you by `eng.link_evidence(...)`).

## Optional encryption (`roxlib[vault]`)

```python
key = EvidenceVault.new_key()                      # keep this safe, out of the repo
ev = eng.evidence.add("secret.bin", encrypt=True, key=key)
eng.evidence.verify(ev.id, key=key)                # verifies the plaintext hash
eng.evidence.export_file(ev.id, "out.bin", key=key)
```

The plaintext SHA-256 is what is verified, so integrity holds with or without
encryption.

## Export & portable archive

```python
eng.evidence.export_file(ev.id, "out.png", redact=True)   # redacts text; binary unchanged
eng.evidence.archive("phoenix-evidence.zip")               # manifest + blobs
```

Odd or hostile filenames are sanitised before storage, and each item gets a unique
directory so a stored blob is never overwritten.
