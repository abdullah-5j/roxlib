# Troubleshooting

### `engagement new` fails with an `AuthorizationError`

Strict mode (the default once a scope is given) rejects an empty asset list, an
invalid date/testing-window, a start after the expiry, or a malformed entry. Fix
the input, or pass `strict=False` for an exploratory policy. See
[authorization](authorization.md).

### `rox engagement close` is refused

A mandatory cleanup item is still outstanding. Run `rox cleanup summary WD` to see
the blockers, then restore/verify or waive them — or
`rox engagement close WD --force --reason "..."` to close with a recorded
exception. See [cleanup](cleanup.md).

### `rox engagement verify` says "no operations recorded yet"

That is expected for a brand-new engagement — the ledger has no entries yet. It is
not an error (exit 0). A real problem reports `PROBLEM (MALFORMED)` or
`PROBLEM (INCONSISTENT)` and exits non-zero.

### A forecast shows `UNKNOWN`

Nothing in the knowledge pack matched the technique or command. That is an honest
"don't know", not a zero-risk result. Add a matching technique to a pack, or
supply a ruleset, if you expected a score.

### `DependencyError: install roxlib[...]`

An optional feature needs its extra:
`pip install "roxlib[sigma]"` (Sigma matching), `"roxlib[vault]"` (evidence
encryption), or `"roxlib[attack]"` (live ATT&CK pull).

### Encrypted evidence won't verify

`verify(id, key=...)` and `export_file(id, ..., key=...)` need the same key the
item was encrypted with. roxlib does not store your key. A wrong or missing key
returns `False` from `verify` (it does not raise).

### Evidence `verify` returns `False`

The stored blob's hash no longer matches, or the blob is missing. Check whether
the file under `evidence/blobs/...` was modified or removed.

### Nothing prints / the banner clutters output

The authorized-use banner goes to **stderr**; set `ROX_NO_BANNER=1` to silence it.
Command output goes to **stdout**.
