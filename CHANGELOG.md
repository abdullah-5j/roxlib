# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.7.11] - 2026-12-26

### Fixed
- **Ledger — refuse to append to a damaged chain.** Before each append the ledger
  now reads and validates the existing chain under the write lock. If the file is
  unreadable, undecodable, torn (an incomplete final record), malformed, missing
  required fields, or its hash chain does not hold, the append is **refused** with a
  clear `LedgerError` and nothing is written. Previously an unreadable/undecodable
  or malformed file could be mistaken for a new ledger and a fresh chain started on
  top of it. A missing or genuinely empty file still legitimately starts a chain.
- **Ledger — never merge two records on one line.** When the final on-disk record is
  complete but not newline-terminated, the next record is safely delimited with a
  newline first, so two JSON objects can never share a physical line (which would
  otherwise make both unreadable). Existing history and line endings are preserved.
- **Ledger — append is consistent with verification across engagements.** The append
  path now rejects (with `LedgerError`) a record bound to a *different* non-empty
  engagement id, the same rule `verify_detailed` enforces, so two handles with
  different ids can no longer leave the file `INCONSISTENT`. The validation logic is
  shared between verification and append to keep the two checks from drifting.
  Absent/unbound ids and authorized same-engagement multi-session writes are
  unaffected.
- **Ledger — a transient lookup never starts a second chain.** Existence is now
  settled under the lock by an *exclusive create* rather than `Path.exists()` plus a
  single read; a file that already exists is always read positively. An inconclusive
  read is reconciled rather than trusted: a `None` (transient "missing") read is
  retried, and an **empty/whitespace** text read is checked against the file's
  **actual bytes on disk** — only a genuinely empty or whitespace-only file starts a
  chain, while an empty read of a file whose bytes are non-empty is retried and, if
  unresolved, refused. A **failed** confirming byte read is treated as inconclusive —
  never as evidence of emptiness — and so can never justify a restart. So neither a
  false "missing" lookup nor a transient/failed empty read can write a new first
  record into an existing ledger. Nothing is truncated, and a refused append
  preserves prior bytes and in-memory state. The genuinely missing / whitespace-empty
  / read-error cases are unchanged.
- **Engagement — a damaged ledger blocks an ordinary close before any manifest
  change.** `Engagement.close()` now pre-checks that the operation ledger can accept
  the mandatory close event (`OperationLedger.ensure_appendable()`) *before* it
  persists the closure. If the ledger is already torn/unreadable/foreign, the close
  is refused with `LedgerError` and the manifest bytes, in-memory state and pending
  edits are left untouched (previously the closure was persisted and then an
  unrecorded close left the engagement closed with no close event). `ensure_appendable`
  settles existence authoritatively via `stat` (a genuine `FileNotFoundError` means a
  new engagement with no ledger yet), not a single possibly-false `Path.exists()`, so
  a transient false "missing" cannot skip validation of an existing torn ledger. A
  missing or empty ledger still closes normally. This pre-check is scoped to
  `close()`; other state changes (e.g. emergency stop) are not made to wait on
  successful logging.
- **Least-privilege file creation.** The operation ledger and the coordination
  `.lock` file are now created owner-only (`0o600`) on POSIX instead of `0o644`
  (addresses `py/overly-permissive-file`); the mode is advisory on Windows.
  Exclusive creation, stable lock identity, existing data and same-user
  cross-process coordination are unchanged, and pre-existing files are never
  silently `chmod`-ed.

### Changed
- **CLI — ledger errors are handled at the dispatcher boundary.** `rox` commands
  (e.g. `engagement close`) convert an unconfirmed ledger sync
  (`LedgerDurabilityError`) into exit code `3`, and any other `LedgerError` (e.g. a
  pre-existing damaged chain that refuses an append) into exit code `4`, each with
  concise guidance on stderr pointing at `rox engagement verify` and, where a state
  change may have persisted, to reconcile — no raw notes, record contents,
  tracebacks, exception chains, or success text, and structured stdout stays usable.
  The `LedgerError` message does **not** claim the action was refused or rolled back:
  a command such as emergency stop persists its state change before logging, so it
  may already be saved even though the ledger event could not be recorded, and the
  operator is told to check the saved engagement. The typed Python API exceptions
  (`.synced`, `.record`, `__cause__`) are unchanged.

### Added
- **`LedgerDurabilityError`** (subclass of `LedgerError`, exposed via
  `roxlib.exceptions`). After a completed write and flush, a failed `fsync` is now
  observable to the caller: `record()` and `record_event()` raise it with
  `.synced = False`, `.record` set to the written record, and the original `OSError`
  preserved as `__cause__`. The row is reflected once in memory and both locks are
  released before the exception is raised; the ledger is never automatically
  re-appended. The error message carries no raw record contents. This signals
  *unconfirmed durability* (reopen and reconcile), not that the write was rejected —
  it does not promise survival across a crash.

### Documentation
- `README.md` and `docs/engagement.md`: corrected the ledger description to state
  it is append-only with best-effort `fsync` and a durability signal, and to
  distinguish it from the atomically-replaced manifest and the
  atomically-replaced-and-fsynced state stores.
- `RELEASING.md`: made the deployment-environment ref guidance version-neutral
  (placeholder `review/X.Y.Z` / `vX.Y.Z`, add-then-remove rotation, no wildcards),
  preserving the `pypi` required reviewer.

## [0.7.10] - 2026-12-25

### Changed
- **Packaging:** adopt the modern SPDX license metadata — `license = "MIT"` plus
  `license-files = ["LICENSE"]`, build requirement `setuptools>=77.0.3`, and
  removed the deprecated `License :: OSI Approved :: MIT License` classifier. Wheel
  and sdist now build with no setuptools license-deprecation warnings and pass
  `twine check --strict`.
- **Python 3.14:** added the `Programming Language :: Python :: 3.14` trove
  classifier now that hosted CI verifies 3.14 compatibility.

### Documentation
- Comprehensive installation guidance in `README.md` and
  `docs/getting-started.md`: virtual environments (Windows/Linux/macOS), PEP 668
  handling for Kali/Debian/Ubuntu, pipx for CLI-only users (with a pipx-vs-venv
  explanation), optional extras, upgrade/uninstall, verification and
  troubleshooting. No `sudo pip` or `--break-system-packages` anywhere.
- `RELEASING.md` updated with the verified TestPyPI + production PyPI process, plus
  a clarification that "a filename is never reusable" applies per filename — one
  release still legitimately uploads several distinct files (sdist + wheels).
- Corrected wording that overstated requirements: a virtual environment is
  **recommended, not required** to install or `import roxlib` (it installs into any
  environment you control), and a production PyPI project name is held but **not an
  absolute permanent claim** — PyPI can reclaim an inactive name under PEP 541.
- Added `## [Unreleased]` tracking and valid release links; removed a placeholder
  changelog link.

### Repository
- Added GitHub issue forms (bug report, feature request), an issue-template
  `config.yml` routing security reports to private disclosure, and a pull-request
  template — each warning against submitting credentials, client evidence or
  confidential engagement data.
- `SECURITY.md` gained an accurate supported-versions policy and now documents that
  GitHub private vulnerability reporting is enabled (Security → "Report a
  vulnerability").
- CI extended with a distribution-verification job (install from wheel and sdist
  outside the checkout; import-path, CLI, extras and no-mandatory-deps checks) and a
  Python 3.14 test leg.
- Marked `RELEASE_READINESS.md` and `PRODUCTION_RELEASE_CHECKLIST.md` as private
  local artifacts via `.gitignore`.

_No runtime features, API changes, or new mandatory dependencies._

## [0.7.9] - 2026-12-25

Three recovery-path fixes driven by an eighth independent suite
(`tests/test_roxlib_recovery_078.py`, 3 failing + 1 passing control on Windows
3.12 and Ubuntu-WSL 3.14 against 0.7.8). No new features; the OS-managed lock
architecture is unchanged; all prior release suites preserved.

### Fixed
- **A rejected close no longer replays over a later save.** `Engagement.close()`
  marked `closed_at` dirty before attempting the write; on a rejected close it
  reset the value but left the field pending, so the session's next unrelated
  `save()` would re-persist the abandoned closure — clobbering a closure another
  session had legitimately committed in the meantime. `close()` now snapshots the
  pending-field state and restores it exactly on failure (adding `closed_at` to,
  rather than replacing, any edits already pending), so a rejected close leaves no
  trace and logs no closure event.
- **Deduplication never hands back corrupt bytes.** The duplicate path trusted a
  matching record's recorded digest even when its stored blob had since changed on
  disk. Adding evidence now reuses a prior blob only when that candidate is
  plaintext, policy-compatible, and still verifies against its recorded hash; a
  damaged or unverifiable match is skipped and the incoming bytes are stored fresh
  instead, so every successful new record verifies after reload. The damaged
  original is left untouched for investigation.
- **An interrupt right after the index swap keeps the committed blob.** `add()`'s
  failure cleanup removed the attempt's owned `blobs/<id>` unconditionally, so a
  crash (e.g. `KeyboardInterrupt`) immediately after the atomic index replace
  deleted bytes the now-committed index referenced. Cleanup now destroys owned
  data only when it can confirm under the shared lock (no nested acquisition) that
  the commit never landed; if the swap completed — or the committed state cannot
  be determined reliably — the bytes are preserved and the interruption
  propagates. Genuine pre-commit failures still clean up exactly as before.

### Verification & coverage
237 source tests pass (the 4 recovery cases added); 59/59 release checks pass
against a freshly built 0.7.9 wheel **run from outside the checkout on Windows
(CPython 3.14.7)**. `twine check` passes on both distributions; ruff and mypy are
clean; bandit reports 0 medium/high (5 pre-existing low B101/B110/B112, none
added). Coverage (coverage JSON totals): **statements 2734/2951 (92.65%)**,
**branches 689/812 (84.85%)**, **combined 90.96%**.

### Platforms & limitations
- Verified locally on **Windows only** (CPython 3.14.7). Linux (Ubuntu) and macOS
  are covered by **hosted GitHub Actions CI**, which runs only on push; this
  release is kept committed locally pending authorization, so no Linux/macOS pass
  is claimed for the 0.7.9 commit.
- Unchanged honest limits: advisory, same-host lock (not distributed, not ACID);
  cross-store operations are idempotent but not a single transaction; two sessions
  writing the same field of the same row is last-writer-wins (counters stay
  exact).

## [0.7.8] - 2026-12-25

Evidence-integrity and closure-atomicity fixes driven by a seventh independent
suite (`tests/test_roxlib_consistency_077.py`, 3 failing on Windows 3.12 and
Ubuntu-WSL 3.14 on 0.7.7). No new features; the OS-managed lock architecture is
unchanged; all prior release suites preserved.

### Fixed
- **Evidence index and blob stay consistent after a failed write.** Adding
  evidence now commits its index entry through the same atomic path as every other
  store write — build a complete temporary index, flush, fsync, then
  `os.replace` under the engagement lock — so the replace is the single commit
  point. A failure before it (copy, encryption, record build, or the index fsync)
  leaves the committed index untouched and removes only the files the failed
  attempt owns (`blobs/<id>`); a shared or already-committed blob is never
  deleted. An index therefore never references missing bytes, a previously
  verified record survives a failed subsequent add, and retrying the same input
  succeeds.
- **Acquisition integrity: digest and size come from the stored bytes.** The
  recorded SHA-256 and size are now derived from the bytes actually written — the
  stored blob for plaintext, and a single in-memory snapshot (the plaintext) for
  encrypted evidence — not from a separate read of the source. A source that
  changes between hashing and storage can no longer desynchronise the record, so
  a successful capture always verifies after reload (deduplication and both
  storage policies included).
- **Closure re-checks mandatory cleanup atomically with the commit.**
  `Engagement.close()` now performs the final read of mandatory cleanup items, the
  force/override check, and the persisted closure as one coordinated operation
  under the engagement lock (inside the locked manifest helper, with no second
  acquisition of the non-reentrant lock). A mandatory item registered by another
  session before the closure commits blocks the close; a rejected close leaves the
  in-memory and on-disk closure state unchanged and emits no close event.

### Verification & coverage
233 source tests pass; 55/55 release checks pass against a freshly built 0.7.8
wheel **run from outside the checkout on Windows (CPython 3.14.7)**; the seeded
four-worker duplicate test passed 10/10 and the distinct-row process test 3/3;
`twine check` passes on both distributions. ruff/mypy/bandit clean. Coverage
(coverage JSON totals): **statements 2720/2932 (92.77%)**, **branches 682/804
(84.80%)**, **combined 91.06%**.

### Platforms & limitations
- Verified locally on **Windows only** (CPython 3.14.7). Linux/macOS are covered
  by **hosted GitHub Actions CI**, which runs only on push; this release is
  committed locally and that run has not happened, so no Linux/macOS pass is
  claimed for this commit.
- Unchanged honest limits: advisory, same-host lock (not distributed, not ACID);
  cross-store operations are idempotent but not a single transaction; two sessions
  writing the same field of the same row is last-writer-wins (counters stay
  exact).

## [0.7.7] - 2026-12-25

Release-blocker fixes driven by a sixth independent suite
(`tests/test_roxlib_commit_076.py`, 3 failing on Windows / 4 on Ubuntu-WSL on
0.7.6). No new features; all prior regression suites preserved.

### Changed — OS-managed locking
- The advisory lock is now a real **kernel byte-range lock** (`fcntl.flock` on
  POSIX, `msvcrt.locking` on Windows) on a persistent `.lock` file, replacing the
  age-based `O_EXCL` scheme. A live holder keeps exclusive access until it
  releases, regardless of elapsed time (0.7.6's 30-second staleness could steal a
  live lock — reproduced on Linux); the kernel releases the lock if the holder
  crashes; acquisition is bounded by a monotonic timeout and fails closed with
  `LockError`. The `stale` parameter is accepted but ignored.
- `tests/test_roxlib_storage_073.py::test_busy_lock_must_not_allow_writing` was
  adapted to hold a genuine lock (a background thread) rather than a sentinel
  file; its safety assertion — a second writer must not enter while the lock is
  held — is unchanged.

### Fixed
- **Replacement never inherits the previous engagement's first record.** Creation/
  replacement and every store/ledger/manifest write now share one coordination
  lock per working directory, and the data/identity checks are held *through
  commit*. A writer that passes its identity check keeps the lock until its row is
  committed, so a concurrent `create(overwrite=True)` either waits and then
  refuses (seeing the committed data) or wins before the writer starts; it can
  never adopt an in-flight row. Covers cached/direct stores. Single-lock ordering;
  wrappers delegate to stores without re-acquiring (no nested, non-reentrant
  acquisition).
- **An ordinary save never restores stale authorization over a damaged manifest.**
  Creation is separated from bound updates: a bound update (save, operator change,
  closure, authorization transition, metadata edit) requires, inside the lock, a
  readable and valid manifest whose engagement id matches the bound session and
  whose authorization block parses. If the manifest is missing, malformed or
  identity-less the update is refused and nothing is written; the denial stands
  until a valid manifest is restored.
- **Interrupted evidence capture leaves no unindexed bytes.** Cleanup now spans
  blob-directory creation, copy, encryption, record construction and commit, and
  removes only the files this attempt owns (`blobs/<id>`), never a shared or
  already-committed blob. After a mid-copy fault, the vault index and the blob
  tree are both empty.

### Verification & coverage
230 source tests pass; 52/52 release checks pass against a freshly built 0.7.7
wheel **run from outside the checkout on Windows (CPython 3.14.7)**; the seeded
four-worker duplicate test passed 10/10 and the distinct-row process test 3/3.
ruff/mypy/bandit clean. Coverage from the coverage JSON totals: **statements
2711/2926 (92.65%)**, **branches 682/804 (84.8%)**, **combined 90.97%**. Note: the
0.7.6 branch figure reported as 697/804 was computed incorrectly (Branch − BrPart,
which is not branch coverage); branch coverage must be read from the JSON totals
(covered_branches / num_branches), consistent with the independent run.

### Platforms & limitations
- Verified locally on **Windows only** (CPython 3.14.7). Linux/macOS are covered
  by **hosted GitHub Actions CI**, which runs when this is pushed; this release is
  committed locally and that run has not completed, so no hosted-CI pass is
  claimed. The independent reviewer's Ubuntu results were via WSL, not run here.
- Unchanged honest limits: advisory, same-host lock (not distributed, not ACID);
  cross-store operations (e.g. `link_evidence`) are idempotent but not a single
  transaction; two sessions writing the *same field of the same row* is
  last-writer-wins (counters are incremented against current state and stay exact).

## [0.7.6] - 2026-12-25

Persistence and isolation milestone driven by a fifth independent suite
(`tests/test_roxlib_persistence_075.py`, 7 of 8 cases failing on 0.7.5; the
disjoint-key metadata control already passed). No new features; all supplied
suites pass unmodified.

### Fixed
- **Engagement isolation through replacement.** Identity is now validated *before
  any side effect* and again at commit. `evidence.add` checks the bound handle
  before copying a blob, and removes any partial blob if the commit is rejected,
  so an old session can no longer drop a file into a replacement engagement. An
  ordinary manifest `save()` (operator change, closure, authorization transition,
  metadata edit) is refused when the on-disk engagement id no longer matches the
  bound session, so a stale handle can't write into its replacement. Stores and
  the ledger re-check identity inside the write lock.
- **No replay of a failed write.** Each mutation is scoped to its own call and
  discarded on any exception, so a pre-commit failure followed by an unrelated
  successful add yields exactly one row and one ledger record (previously two rows
  and one event). A failure *before* commit leaves no change; a failure *after*
  persistence is, by definition, already durable.
- **Decisions are made on current data inside the write lock.** For findings, the
  insert-vs-merge choice is now made by deduplication key against the latest
  on-disk rows under the lock, returning the actually-persisted id; two writers
  that both start from an empty store converge to one row with an exact count, and
  `dedup=False` still forces a distinct row. For cleanup, `restore`/`verify`
  re-validate on the latest row, so a `restore` respects a waiver another session
  already committed.
- **JSON metadata preserved.** The per-session metadata baseline is now a deep
  copy, so an in-place edit of a nested value (e.g. appending to a list) survives
  `save()`; a missing key is distinguished from an explicit `null`; and disjoint
  key additions/deletions across sessions still merge correctly.

### Changed — locking
- Reverted the 0.7.5 PID/release-marker lock scheme. It introduced a
  release/reacquire race (a waiter could reclaim a lock the previous holder then
  deleted) that let two processes enter the critical section at once and corrupt
  concurrent writes on Linux — this is what turned 0.7.5 CI red. Restored the
  robust lock: a `.lock` file created with `O_EXCL` (atomic acquire), removed on
  release, reclaimed only after it has been untouched for `stale` seconds (crash
  recovery). The acquire path never opens/reads the lock file — it only stats the
  mtime — which keeps a waiter from ever blocking the holder's delete.

### Scope, recovery, and honest limits
- The lock is an **advisory, same-host** lock over roxlib's own writers; it is not
  a distributed lock and makes **no database/ACID guarantee**. Cross-store
  operations (`link_evidence` touches the finding and the evidence record under
  separate locks) are not a single transaction; each side is idempotent, so
  re-running after a crash between the two reconciles them. Two sessions setting
  the *same field of the same row* is last-writer-wins (counters excepted — they
  are incremented against current state and stay exact).

### Verification
226 tests pass. Coverage: line 92.6%, branch 86.7%, combined 90.81%.
ruff/mypy/bandit clean. 48/48 independent + storage + process + integrity +
persistence cases green against a freshly installed 0.7.6 wheel (parent imports
from site-packages; workers run outside the checkout). The seeded four-worker
duplicate test was repeated 10× — every run one row, 41 occurrences, 41 verified
ledger records. Tested on Windows locally; Linux/macOS pending CI.

## [0.7.5] - 2026-12-25

Integrity milestone driven by a fourth independent suite
(`tests/test_roxlib_integrity_074.py`, 6 cases failing on 0.7.4). No new
features. All supplied suites pass unmodified.

### Fixed
- **Engagement identity is enforced before every write.** Each store and the
  ledger now check, inside the write's locked critical section, that the
  engagement persisted at the workdir is still the one the session is bound to,
  and reject a stale handle with `EngagementError` before writing any blob, row or
  ledger record. After a pristine engagement is replaced, an old session can no
  longer write its finding into the new engagement. Covers both the public
  wrappers (`add_finding`, …) and direct store access.
- **Read-validate-modify-persist runs on current state, as one unit.** Findings,
  cleanup and evidence now apply each change as a function of the *current
  on-disk row* inside the lock, instead of rewriting a whole row from an earlier
  snapshot. Unrelated fields on the same row are preserved (e.g. a concurrent
  assignment survives a status change), duplicate `occurrences` increment exactly
  once per successful call even under 4-way process contention, and forward and
  reverse evidence links stay consistent.
- **Metadata round-trip restored (0.7.3 behaviour).** An in-place edit to
  `engagement.metadata` followed by `save()` survives reload. `save()` merges
  metadata at the key level against a per-session baseline, so additions,
  deletions and disjoint edits by separate sessions are all preserved alongside
  concurrent handover, closure and emergency-stop changes.
- **Lock no longer steals from a live holder by elapsed time alone.** The lock
  records the holder PID and is reclaimed only when the holder has released it (an
  explicit marker written before unlink) or its process is no longer alive; a slow
  but live writer keeps its lock. A released-but-undeleted lock file (possible when
  a Windows delete loses a cross-process race) is still reclaimable, so contention
  cannot wedge. A non-numeric/foreign lock file falls back to a time-based stale
  check.

### Recovery, lock order, and honest limits
- **Lock order / no nested acquisition.** A write holds exactly one store lock at
  a time; the identity guard reads the manifest *without* taking the manifest
  lock, so locks are never nested and there is no lock-order cycle.
- **Partial failure across stores.** `link_evidence` updates two files (the
  finding and the evidence record) under separate locks; it is not a single
  atomic transaction. Each side is idempotent (links are unioned), so re-running
  `link_evidence` after a crash between the two writes reconciles them; the ledger
  records the intent.
- These are **not** database/ACID guarantees. The lock is an advisory, local
  filesystem lock; cross-store operations are not atomic; two sessions setting the
  *same* field of the *same* row is last-writer-wins (counters excepted — they are
  incremented against current state, so they stay exact).

### Verification
218 tests pass; ~90% branch coverage; ruff/mypy/bandit clean. 40/40 independent +
storage + process + integrity cases green against a freshly installed 0.7.5 wheel
(parent imports from site-packages; workers run outside the checkout). The
four-worker duplicate test was repeated 12× — every run: one row, 41 occurrences,
41 ledger records, verified chain, worker exit codes 0. Tested on Windows only
(local); Linux/macOS exercised via CI on prior releases.

## [0.7.4] - 2026-12-25

Transactional storage hardening, driven by a third independent suite
(`tests/test_roxlib_storage_073.py`, 7 cases failing on 0.7.3). No new features.

### Storage decision (SQLite vs file locking, revisited)
Re-evaluated SQLite as the mission asked. **Retained file-based storage** and
demonstrated equivalent transactional guarantees through tests (the 7 deterministic
storage cases plus new genuine multi-process tests), rather than migrating the
inspectable JSONL formats and the tamper-evident hash-chained ledger to SQLite.

### Fixed
- **The lock no longer processes unlocked after timeout (fail-closed).**
  `roxlib._locking.file_lock` now raises `LockError` when it cannot acquire the
  lock within the timeout; a write is never performed without the lock. A lock
  abandoned by a crashed holder (older than `stale`, default 30s) is still
  reclaimed, so the tool cannot wedge permanently.
- **Concurrent edits to an existing record are preserved.** Findings, cleanup and
  evidence now persist with per-row **dirty tracking**: a writer rewrites only the
  rows it actually changed, on top of the current on-disk state, under the lock.
  A session adding one record can no longer roll back another session's edit to a
  different row — or to a field of a row it did not touch (row-level
  UPDATE/INSERT semantics).
- **Emergency stop preserved between a save's read and replace.** The manifest now
  uses per-field dirty tracking: an ordinary `save()` writes back only the fields
  this session changed, so a stop (or close, or operator change) arriving from
  another session mid-save is not rolled back.
- **Engagement isolation for unmanaged directories** (also covered here): creating
  over a directory with existing data is refused even with the manifest missing.
- **Windows multi-process robustness.** Reads retry through the brief window when
  another process atomically replaces a file; `os.replace` retries when a
  lock-free reader holds the target open; and the lock treats Windows'
  ERROR_ACCESS_DENIED on a pending-delete lock file as contention. The operation
  ledger now shares the same hardened lock and resilient reads.

### Added
- `tests/test_concurrency_processes.py`: genuine independent-process concurrency
  tests (real OS processes writing the same engagement at once) that assert no
  records are lost and the ledger chain stays intact.

### Verification
212 tests pass (210 acceptance cases + 2 new process-concurrency cases); ~91%
coverage; ruff/mypy/bandit clean; 34/34 independent + storage + process cases
green against a freshly installed 0.7.4 wheel; process test stable across repeated
runs.

### Known limitations (honest)
- The lock is **advisory/cooperative**: it coordinates roxlib processes on a local
  filesystem. An external program editing the files directly bypasses it, and
  O_EXCL semantics vary on some network filesystems (NFS/SMB).
- **Same field, same row, two sessions**: last writer wins for that one field (no
  record or other-field loss). roxlib does not do field-level three-way merge.
- Under extreme sustained contention a write may **fail closed** with `LockError`
  rather than lose data — the intended trade-off.

## [0.7.3] - 2026-12-25

Concurrency and deserialization hardening, driven by a second independent suite
(`tests/test_roxlib_release_073.py`, 7 cases failing on 0.7.2). No new features.

### Storage: reliable writer coordination (file locking)
Evaluated SQLite versus file locking. **Chose a stdlib advisory file lock**
(`roxlib/_locking.py`) over SQLite: it adds no dependency, keeps the inspectable
append-only JSONL formats and the hash-chained, tamper-evident ledger intact, and
is consistent with the lock the ledger already uses. SQLite would have forced a
migration of every on-disk format (including the hash chain) for no behaviour the
lock does not already provide here. Findings and cleanup now persist through a
**lock-guarded, merge-on-write** `_rewrite`: a writer takes the lock, re-reads the
file, unions its records with what is on disk (in-memory winning for a shared id),
and writes — so no write proceeds without the lock and a writer working from a
stale snapshot cannot drop another session's records.

### Fixed
- **Concurrent finding/cleanup record loss.** Two sessions whose writes interleave
  at the `_rewrite` boundary now both survive (union by id), instead of the later
  writer clobbering the earlier one.
- **Emergency stop preserved across every save path.** An ordinary `save()` (e.g.
  `set_operator()` or `close()` from a stale session) now reconciles authorization
  from disk before writing, so it can no longer roll back an emergency stop set by
  another session. `emergency_stop()` / `resume()` / `create()` still write
  authoritatively.
- **Strict validation on deserialization.** `Authorization.from_dict` now enforces
  strict rules on reload: a strict policy with an empty asset list, or an invalid
  `starts_at` / `expires_at` timestamp, raises `AuthorizationError` instead of
  loading a silently-more-permissive policy (a dropped expiry no longer slips
  through).
- **Engagement isolation for unmanaged directories.** `create()` refuses a
  directory that already holds engagement data (ledger, evidence, findings or
  cleanup) even when the manifest is missing or renamed, so a new engagement can
  never inherit another's records.

### Verification
203 tests pass (incl. 18 + 7 independent); ~91% coverage; ruff/mypy/bandit clean;
25/25 independent cases green against a freshly installed 0.7.3 wheel.

## [0.7.2] - 2026-12-25

Reliability milestone driven by an independent 18-case acceptance suite
(`tests/test_roxlib_release.py`, 14 failing before this release). No new features;
all fixes are to existing behaviour, with the suite now passing against a freshly
installed wheel.

### Fixed
- **Overnight testing windows.** A time in the early-morning portion of an
  overnight window (e.g. `Mon-Fri 18:00-06:00`) is now in-window only if the
  *previous* day is approved. Monday 03:00 is correctly **out** of window (its
  session would have started Sunday evening); Tuesday–Saturday mornings stay in.
- **Legacy window migration.** The old serialized form
  (`"[0, 1, 2, 3, 4] 18:00:00-06:00:00"`, a weekday list with seconds) is now
  migrated correctly, and times with seconds parse. An unmigratable window raises
  `AuthorizationError` instead of being silently dropped (which could turn a
  restricted policy permissive).
- **Unusable manifest fails safe.** If the engagement manifest is missing,
  truncated, not valid JSON, or has no authorization block, an existing session's
  scope checks now **deny** (and `authorize()` raises) rather than falling back to
  a possibly-stale permissive copy.
- **Stale handover cannot cancel a stop.** `set_operator()` reconciles
  authorization from disk before saving, so a stale session changing the operator
  can no longer overwrite a newer emergency stop.
- **Stale session cannot close over pending work.** `close()` re-reads the cleanup
  log from disk, so an engagement loaded before a cleanup item was registered can
  no longer close past it.
- **Concurrent record preservation.** Finding and cleanup writes reconcile with
  disk before persisting, so a second session adding a record no longer overwrites
  records written by the first.
- **Client-data isolation.** `create(overwrite=True)` now refuses to replace an
  engagement that has recorded data (ledger, evidence, findings, cleanup), so a
  replacement engagement cannot inherit another's data. Use a clean directory.
- **Evidence storage policy.** A request to `add(..., encrypt=True)` is no longer
  silently satisfied by an existing plaintext duplicate; deduplication applies
  only when the storage policy matches, so the encrypted copy is actually stored.
- **Redaction covers retest notes.** Redacted reports now scrub retest notes (and
  finding notes), not just descriptions/recommendations.
- **Structured ledger error on invalid bytes.** A ledger file containing invalid
  UTF-8 now loads without raising and `verify_detailed()` returns a structured
  `UNREADABLE` state, instead of propagating a `UnicodeDecodeError`.
- **CLI matches the Python default.** `rox engagement new` is now strict
  (deny-by-default) like `Engagement.create`; a new `--permissive` flag opts into
  a non-strict policy. `rox engagement verify` already treats a brand-new (no
  operations) ledger as "no operations recorded yet" rather than tampered.

## [0.7.1] - 2026-12-25

Documentation and test-coverage pass.

### Added
- A `docs/` guide set: getting-started, architecture, authorization, engagement,
  evidence, cleanup, findings, reporting, collaboration, foresight, CLI reference,
  privacy, migrations and troubleshooting.
- Substantial CLI and library test coverage (overall coverage ~82% → ~91%).

### Fixed
- `rox engagement verify` no longer reports a brand-new engagement (no operations
  recorded yet) as "TAMPERED". It now names the ledger state and treats an
  absent/empty ledger as "no operations recorded yet" (exit 0); only genuine
  corruption of recorded operations fails.

## [0.7.0] - 2026-12-25

Phase 6 — **Collaboration / handover**: operator assignments and a handover
summary so an engagement can pass cleanly between operators.

### Added
- An **assignee** on findings and cleanup items, with `eng.assign_finding(id,
  operator)` / `eng.assign_cleanup(id, operator)` (both logged to the ledger).
- `eng.set_operator(name)` to change the lead operator on a shift handover
  (persisted; logged as `operator_changed`).
- `roxlib.collaboration` + `eng.handover()` / `eng.handover_data()`: a summary
  that shows the lead operator, emergency-stop state, open findings grouped by
  assignee, outstanding cleanup grouped by owner, how much is **unassigned**, and
  ledger status — with optional redaction. Resolved findings and cleanup are
  excluded.
- CLI: `rox handover <workdir>`, plus `rox finding assign` and `rox cleanup
  assign` (`--to <operator>`); `list` output now shows `@assignee`.

## [0.6.0] - 2026-12-25

Phase 5 — **Reporting**: client-ready deliverables from the engagement record.

### Added
- `roxlib.reporting` subsystem and `eng.report(...)` / `eng.export_report(...)`.
- **Two audiences**: `executive` (posture at a glance — engagement meta, severity
  counts, critical/high findings, cleanup closure state; no hashes or raw detail)
  and `technical` (the full record — every finding with detail and evidence links,
  the evidence inventory, cleanup items, authorization, and ledger integrity).
- **Three formats**: `json`, `markdown`, `html` (self-contained, styled).
- **Redaction**: `redact=True` runs free-text (descriptions, recommendations,
  notes, reasons) through the secret/PII redactor. Evidence blobs are never
  included — only metadata.
- `export_report(path)` infers the format from the file extension and records a
  `report_exported` entry in the hash-chained ledger.
- CLI: `rox report <workdir> [--format ...] [--audience ...] [--redact] [--out FILE]`.

## [0.5.0] - 2026-12-24

Phase 4 — **Finding management**: severity, status lifecycle, evidence links,
deduplication and retest tracking.

### Added
- `roxlib.findings` subsystem (`Finding`, `FindingStore`, `Severity`,
  `FindingStatus`, `RetestResult`) and `eng.findings` / `eng.add_finding(...)`.
- **Severity** (info→critical, ranked) and a **status lifecycle**: open →
  confirmed → remediated, plus accepted_risk and false_positive.
- **Deduplication** by default: the same issue (normalised title + affected
  asset) reported again is merged into the existing finding — occurrences are
  counted and evidence links combined — instead of creating a duplicate
  (`dedup=False` to opt out).
- **Evidence links**: `eng.link_evidence(finding_id, evidence_id)` validates the
  evidence against the vault and records the link on both sides (finding →
  evidence and evidence → finding).
- **Retest tracking**: `eng.retest_finding(id, "remediated" | "still_vulnerable"
  | "not_tested", ...)` appends a timestamped result and updates status
  (remediated → REMEDIATED, still_vulnerable → CONFIRMED).
- Optional CVSS and CWE fields; tags; per-finding notes.
- `Engagement.summary()` now reports `findings` (totals, open count, counts by
  severity and status). Every change mirrors to the hash-chained ledger
  (`finding_added` / `finding_duplicate_merged` / `finding_status_changed` /
  `finding_evidence_linked` / `finding_retested`). Id prefix lookup.
- CLI: `rox finding add|list|show|status|retest|link`.

## [0.4.0] - 2026-12-24

Phase 3 — the **Cleanup Tracker** with closure-BLOCKED gating.

### Added
- `roxlib.cleanup` subsystem (`CleanupItem`, `CleanupStatus`, `CleanupTracker`)
  and `eng.cleanup` / `eng.register_cleanup(...)`. Register each authorized
  temporary change (added account, dropped file, config/service/registry edit)
  and track its restoration status through a lifecycle:
  **pending → restored → verified**, or **waived** (residual explicitly accepted
  with a reason).
- **Closure gating**: `eng.close()` is refused while any *mandatory* cleanup item
  is outstanding, with a clear list of blockers and an `ENGAGEMENT CLEANUP SUMMARY`.
  `close(force=True, reason=...)` closes despite outstanding items and records
  `engagement_closed_with_exceptions`. An item that `verify_required` stays
  outstanding until verified; optional items never block.
- **Accountability**: every registration and transition is mirrored to the
  hash-chained ledger (`cleanup_registered` / `cleanup_restored` /
  `cleanup_verified` / `cleanup_waived`), and closure is recorded.
- `Engagement.summary()` now reports `cleanup` (counts + closure state) and
  `closed_at`; the manifest persists `closed_at`.
- Cleanup and evidence ids can be referenced by a **unique prefix** (the short id
  the CLI prints), not only the full hex id.
- CLI: `rox cleanup register|list|restore|verify|waive|summary` and
  `rox engagement close [--force --reason ...]`.

## [0.3.0] - 2026-12-24

Phase 2 — the **Evidence Vault**: a local, offline-first, accountable store for
engagement evidence.

### Added
- `roxlib.evidence` subsystem (`Evidence`, `EvidenceVault`) and `eng.evidence` /
  `eng.add_evidence(...)`. Adding evidence also appends an `evidence_added` entry
  to the engagement's hash-chained ledger.
- **Provenance** on every item: unique id, engagement id, operator, acquisition
  timestamp, original filename, size, content type, SHA-256, classification
  (`public`/`internal`/`confidential`/`secret`), tags, and finding links.
- **Integrity**: streamed SHA-256 (large files never load whole); `verify()` /
  `verify_all()` recompute from disk and detect tamper or a missing blob.
- **Deduplication**: identical content is stored once and later adds are recorded
  as `duplicate_of` the original.
- **Safety**: hostile/odd filenames are sanitised before storage; unique per-item
  directories mean a stored blob is never overwritten; nothing is ever collected
  automatically — evidence is only what an operator explicitly adds.
- **Optional at-rest encryption** via `roxlib[vault]` (`cryptography`/Fernet) with
  an operator-supplied key; the plaintext hash is still what's verified.
- **Redaction** (`redact_text` / `redact_bytes`) for secrets and PII, usable on
  export (`export_file(..., redact=True)`); binary content is left unchanged.
- **Retention** helpers and `vault.expired(at=...)` (roxlib never auto-deletes).
- **Portable archive**: `vault.archive(dest.zip)` writes a self-describing bundle
  (metadata manifest + blobs).
- CLI: `rox evidence add|list|show|verify`.

## [0.2.1] - 2026-12-24

Reliability milestone (Phase 1). Fixes four confirmed persistence/integrity bugs
in the engagement spine, with regression tests for each.

### Fixed
- **Authorization persistence was lossy**: testing windows (and emergency-stop
  metadata) were dropped on save→reopen. Serialization is now lossless, versioned
  (`schema_version`), and migrates the legacy window string form.
- **`strict` mode was stored but not enforced**: it now rejects empty asset lists,
  invalid timestamps, malformed testing windows, contradictory date ranges and
  malformed entries with a typed `AuthorizationError` (new engagements default to
  `strict=True`; low-level `Scope` stays permissive).
- **Ledger verification was unreliable**: a **missing** or **empty** ledger
  reported INTACT, and malformed records were silently skipped. `verify()` now
  reads from disk and returns a structured `VerificationResult`/`LedgerState`
  (VERIFIED / MISSING / EMPTY / MALFORMED / INCONSISTENT / UNREADABLE) with the
  offending line number; `verify()` is True only when VERIFIED.
- **Emergency-stop could disagree across sessions**: engagements now re-read the
  authoritative authorization from disk at decision time, record the operator,
  reason and timestamp, and never let missing state yield an authorization
  success.

### Added
- **Engagement isolation**: a permanent `engagement_id` distinct from the
  per-process session id; refusal to initialise over an existing engagement
  (`overwrite=True` to replace); atomic manifest writes (`os.replace`); records
  carry the engagement id and mixing is flagged by verification.
- **Concurrency**: advisory cross-process file lock + per-instance lock, with each
  append re-reading the true previous hash from disk.
- **Timezone correctness**: naive datetimes are treated as UTC; inclusive/exclusive
  date boundaries; deterministic clock injection via an `at=` parameter.
- Unknown forecasts now render as **UNKNOWN**, never a completed `INFO 0/100`,
  across text/Markdown/HTML. `rox --version`.

## [0.2.0] - 2026-12-24

Repositioned as **the offline SDK for running authorized red-team engagements**,
with detection forecasting kept first-class as the OPSEC pre-flight.

### Added
- **`Engagement`** (`roxlib.Engagement`): the engagement spine — name/client/
  operator/authorization metadata, an operation ledger, a Foresight pre-flight
  (`engagement.forecast(...)` forecasts **and** records), scope-enforced
  `record_operation`, `emergency_stop`/`resume`, and save/load persistence under a
  working directory.
- **`Authorization`** (`roxlib.Authorization`): hardened scope — authorized
  assets, explicit **exclusions** (which override assets), engagement **expiry**,
  approved **testing windows** (e.g. `Mon-Fri 18:00-06:00`, overnight-aware), an
  **emergency stop**, strict validation, and an append-only scope-change history.
- **Ledger hardening**: records are now written with `flush()` + `os.fsync()` for
  durability; a shared `_commit` path; and a `record_event` for non-forecast
  engagement events (operations, stop/resume).
- **CLI**: `rox engagement new|show|stop|resume|verify`.

### Changed
- Package description/README reframed around engagement management; Foresight is
  now presented as the OPSEC pre-flight within an engagement.

## [0.1.0] - 2026-12-24

Initial release — Roxlib Foresight, pre-execution detection forecasting.

### Added
- **Forecast engine** (`roxlib.forecast`): a planned action (ATT&CK technique id or
  a modeled command) → emitted telemetry, matched detection rules, an explainable
  0–100 detectability score, the loudest indicator, and quieter alternatives.
- **Telemetry modeling** from ATT&CK data components → Sysmon / Windows Security
  event IDs (following the Center for Threat-Informed Defense sensor mappings) —
  behavior-based, not command-string matching.
- **Behavior classifier**: maps a command to technique(s) by curated signatures;
  an unrecognised action returns an honest "unknown".
- **Detection matching**: bundled **rox-seed** rules plus an optional importer
  for a real **SigmaHQ** rule directory (`[sigma]` extra), matched by `attack.tXXXX`
  tags so your own coverage drives the forecast.
- **Explainable scoring** with diminishing returns + a loudest-indicator bonus;
  every point is attributed in `score_breakdown`.
- **Curated knowledge pack** (data v0.2.0): ~50 Windows techniques across all ten
  ATT&CK tactics, with data components, indicators, command signatures, ~44 seed
  rules, and quieter alternatives.
- **Tamper-evident operation ledger** (hash-chained JSONL) with `verify()`.
- **Reporting**: Markdown, self-contained HTML (escaped), and an ATT&CK Navigator
  layer export.
- **Engagement scope guard** (`roxlib.scope`) shared across the Roxlib suite.
- **CLI** (`rox`): `forecast`, `plan`, `techniques`, `verify-ledger`.
- Typed (`py.typed`), 45 tests (~91% coverage), `ruff` / `mypy` / `bandit` clean.

- **Linux coverage** (`platform="linux"` / `--platform linux`): a second curated
  pack (~18 techniques) modeling **auditd** record types and **Sysmon-for-Linux**
  events; telemetry events now carry int (Sysmon/Security) or string (auditd) ids.
- **Knowledge-base tooling** (`roxlib.kb` / `rox kb`): ATT&CK coverage
  analysis, Sigma-ruleset coverage, and a pack scaffolder that pulls full MITRE
  ATT&CK (via the `[attack]` extra) and normalises data components to Roxlib's
  telemetry map.
- **CI/CD**: GitHub Actions CI (ruff, mypy, pytest matrix 3.9–3.13, bandit,
  packaging), CodeQL, Dependabot, pre-commit, and a Trusted-Publishing release
  workflow (see `RELEASING.md`).

### Notes
- Cloud audit logs and an infrastructure-exposure pillar are roadmap.
- The score is a relative loudness estimate, not a probability.

[Unreleased]: https://github.com/abdullah-5j/roxlib/compare/v0.7.10...HEAD
[0.7.10]: https://github.com/abdullah-5j/roxlib/releases/tag/v0.7.10
[0.7.9]: https://github.com/abdullah-5j/roxlib/releases/tag/v0.7.9
