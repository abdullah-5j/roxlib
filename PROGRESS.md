# roxlib — transformation progress

Tracks the multi-phase effort to turn roxlib (formerly veroxlib) into a
production-quality, offline-first SDK for managing authorized red-team engagements.
Legend: ✅ done & verified · 🟡 partial · ⬜ pending · ⛔ out of scope.

## Baseline (verified before work)
- Renamed **veroxlib → roxlib** (package/import/CLI/brand). PyPI name `roxlib` is
  available; `verox` was taken.
- Reproduced 4 confirmed bugs against 0.2.0: authz windows lost on round-trip;
  `strict` not enforced; missing ledger → INTACT; empty ledger → INTACT.

## 0.7.9 — recovery paths (rejected close / corrupt-dedup / post-swap interrupt) — ✅ verified local
Eighth independent suite (`tests/test_roxlib_recovery_078.py`, 3 fail + 1 passing
control on Windows 3.12 / Ubuntu-WSL 3.14 against 0.7.8) now green; architecture
unchanged; all prior suites preserved. Fixes: (1) `close()` snapshots and restores
the pending-field state on a rejected close (adds `closed_at` to, never replaces,
pending edits) so a failed close no longer leaves `closed_at` dirty for a later
`save()` to replay over another session's committed closure; rejection logs no
event. (2) Dedup reuses a prior blob only if the candidate is plaintext,
policy-compatible, and still verifies against its recorded hash — a corrupt/changed
match is skipped and the incoming bytes stored fresh (every new record verifies
after reload); the damaged original is left for investigation. (3) `add()` failure
cleanup removes the owned blob only when it can confirm under the shared lock (no
nested acquire) that the commit never landed; a completed swap — or an undeterminable
state — preserves the bytes and propagates the interrupt, while genuine pre-commit
failures still clean up as before. Verified: 237 source tests; 59/59 release checks
vs a fresh 0.7.9 wheel outside the checkout on **Windows CPython 3.14.7**; twine
clean; ruff/mypy clean; bandit 0 medium/high (5 pre-existing low, none added).
Coverage (JSON): statements 2734/2951 (92.65%), branches 689/812 (84.85%), combined
90.96%. **Windows only locally**; Linux (Ubuntu) / macOS via hosted CI (not run).
**Kept local — not pushed.**

## 0.7.8 — evidence integrity & closure atomicity — ✅ verified local
Seventh independent suite (`tests/test_roxlib_consistency_077.py`, 3 fail on
Windows 3.12 / Ubuntu-WSL 3.14 on 0.7.7) now green; OS-lock architecture retained;
all prior suites preserved. Fixes: (1) evidence add commits its index via the
atomic temp+fsync+replace path (replace = commit point); a failure before it keeps
the committed index intact and removes only the failed attempt's private blob,
never a shared/committed one (a prior verified record survives a failed add;
retry works). (2) Digest/size derived from the stored bytes — the stored blob for
plaintext, a single plaintext snapshot for encrypted — so a source changing
between hash and store can't desync; successful captures verify after reload. (3)
close() does the final mandatory-cleanup read + override check + closure persist as
one coordinated op under the engagement lock (locked manifest helper, no double
acquire); a concurrent mandatory registration before commit blocks the close, and
a rejected close leaves state unchanged with no close event. Verified: 233 source
tests; 55/55 release checks vs a fresh 0.7.8 wheel outside the checkout on
**Windows CPython 3.14.7**; dup 10/10, distinct 3/3; twine clean; ruff/mypy/bandit
clean. Coverage (JSON): statements 2720/2932 (92.77%), branches 682/804 (84.80%),
combined 91.06%. **Windows only locally**; Linux/macOS via hosted CI (not run).
**Kept local — not pushed.**

## 0.7.7 — release blockers (locking/isolation/evidence/auth-recovery) — ✅ verified local
Sixth independent suite (`tests/test_roxlib_commit_076.py`, 3 fail Windows / 4
Ubuntu-WSL on 0.7.6) now green. Fixes: (1) OS-managed kernel byte-range lock
(fcntl/msvcrt) — a live holder keeps exclusivity regardless of elapsed time
(0.7.6's age-based steal could take a live lock on Linux), crash-release, monotonic
timeout, fail-closed; busy-lock fixture adapted to a real held lock (assertion
unchanged). (2) Replacement isolation — creation/replacement and all store writes
share one per-workdir coordination lock, identity held through commit, single-lock
ordering, no nested re-acquire; a replacement can't adopt an in-flight row. (3)
Ordinary save refuses on a missing/malformed/identity-less manifest (creation
separated from bound updates; bound update needs a valid matching manifest +
authorization, else no write; denial stands until recovery). (4) Evidence cleanup
spans create/copy/encrypt/construct/commit and removes only the failed attempt's
blob dir. Verified: 230 source tests; 52/52 release checks vs a fresh 0.7.7 wheel
outside the checkout on **Windows CPython 3.14.7**; dup 10/10, distinct-row 3/3;
ruff/mypy/bandit clean. Coverage (JSON totals): statements 2711/2926 (92.65%),
branches 682/804 (84.8%), combined 90.97%. **Windows only locally**; Linux/macOS
via hosted CI (not run — kept local). Corrected the branch-coverage methodology
(read from JSON, not Branch−BrPart). **Kept local — not pushed.**

## 0.7.6 — persistence & isolation milestone — ✅ complete & verified (local)
Fifth independent suite (`tests/test_roxlib_persistence_075.py`, 7/8 failing on
0.7.5) now green; all supplied suites unmodified. Fixes: (1) replacement isolation
— identity validated before any side effect (evidence add guards before the blob
copy and cleans up on rejection) and at commit; ordinary manifest saves refuse a
stale handle (operator/closure/auth/metadata). (2) No replay — each store mutation
is scoped to its own call and discarded on exception (a failed write + later add =
one row, one ledger record). (3) Decisions under the lock — findings resolve
insert-vs-merge by dedup key on current rows (two empty-start sessions → one row,
exact count, persisted id; dedup=False preserved); cleanup restore/verify
re-validate the latest row (restore respects a committed waiver). (4) Metadata —
deep-copied baseline (nested in-place edits survive), missing-key ≠ explicit null,
disjoint merge/deletion preserved. **Locking:** reverted the 0.7.5 PID/marker
scheme, which caused a release/reacquire double-holder race that corrupted
concurrent Linux writes (turned 0.7.5 CI red); restored the robust O_EXCL +
mtime-staleness lock (fail-closed, crash-reclaim, never opens the lock file).
Honest limits: advisory same-host lock, not ACID; cross-store ops not atomic
(idempotent, re-run reconciles); same-field same-row is last-writer-wins (counters
exact). Verified: 226 tests, line 92.6% / branch 86.7% / combined 90.81%,
ruff/mypy/bandit clean, 48/48 independent green vs a fresh 0.7.6 wheel, duplicate
test 10/10. Windows only locally. **Kept local — not pushed.** Note: 0.7.5 is on
GitHub with RED CI (the lock regression); 0.7.6 fixes it.

## 0.7.5 — engagement-integrity milestone — ✅ complete & verified (local)
Fourth independent suite (`tests/test_roxlib_integrity_074.py`, 6 cases, all
failing on 0.7.4) now green, all supplied suites unmodified. Fixes: (1) identity
guard — stores and the ledger reject a stale engagement handle inside the write's
locked critical section (a replaced engagement can't inherit an old session's
writes), covering public wrappers and direct store access; (2) each mutation is
applied to the *current on-disk row* under the lock (unrelated fields preserved,
`occurrences` incremented exactly once under real contention, evidence links
consistent both ways); (3) metadata round-trip restored via key-level merge vs a
per-session baseline; (4) lock reclaims only a released/dead holder, never a live
one by elapsed time, and writes a release marker before unlink so a lost Windows
delete race can't wedge. Lock order: one store lock at a time, guard reads the
manifest lock-free (no nesting). Honest limits documented (advisory local-fs lock;
cross-store ops not atomic; same-field concurrent set is last-writer-wins, counters
excepted). Verified: 218 tests, ~90% coverage, ruff/mypy/bandit clean, 40/40
independent green vs a fresh 0.7.5 wheel, four-worker duplicate test 12/12
(1 row, 41 occurrences, 41 ledger records, verified chain, exit codes 0). Windows
only locally; Linux/macOS via CI on earlier releases. **Kept local — not pushed.**

## 0.7.4 — transactional storage hardening — ✅ complete & verified
Third independent suite (`tests/test_roxlib_storage_073.py`, 7 cases, all failing
on 0.7.3) now green. Fixes: the lock is **fail-closed** (raises `LockError` on
timeout; never writes unlocked; still reclaims locks abandoned >30s);
findings/cleanup/evidence persist with **per-row dirty tracking** (a writer
rewrites only rows it changed, so concurrent edits to other rows/fields survive);
the manifest uses **per-field dirty tracking** (a stop/close/operator change
arriving mid-save is preserved); Windows multi-process robustness (retry reads and
`os.replace` through atomic-replace windows; treat ERROR_ACCESS_DENIED as
contention; ledger shares the hardened lock). **Storage decision:** re-evaluated
SQLite, retained file storage, demonstrated equivalent guarantees via the
deterministic suite + new genuine multi-process tests
(`tests/test_concurrency_processes.py`). Verified: 212 tests (210 acceptance + 2
process), ~91% coverage, ruff/mypy/bandit clean, 34/34 independent+storage+process
green vs a fresh 0.7.4 wheel. Honest limits: advisory/local-fs lock; same-field
same-row is last-writer-wins; extreme contention fails closed (LockError).

## 0.7.3 — concurrency & deserialization hardening — ✅ complete & verified
A second independent suite (`tests/test_roxlib_release_073.py`, 7 cases, all
failing on 0.7.2) is now green. Fixes: transactional lock-guarded merge-on-write
for findings/cleanup (`roxlib/_locking.py`); emergency-stop preserved across every
save path (ordinary `save()` reconciles auth from disk; `emergency_stop`/`resume`/
`create` write authoritatively); strict validation enforced in
`Authorization.from_dict` (empty strict scope / invalid timestamps raise);
engagement isolation refuses a directory with existing data even when the manifest
is missing. **Storage decision:** chose a stdlib advisory file lock over SQLite —
no new dependency, keeps the inspectable JSONL + tamper-evident hash chain, matches
the ledger's existing lock. Verified: 203 tests pass (incl. 18+7 independent), ~91%
coverage, ruff/mypy/bandit clean, 25/25 independent green vs a fresh 0.7.3 wheel.
No remaining failures.

## 0.7.2 — independent acceptance suite — ✅ complete & verified
An external review supplied `tests/test_roxlib_release.py` (18 cases, 14 failing
on 0.7.1). All 14 were real bugs and are fixed (see CHANGELOG 0.7.2): overnight
window correctness, legacy window migration, fail-safe on an unusable manifest,
stale-session protection for operator-change and closure, concurrent
finding/cleanup record preservation, overwrite client-data isolation, evidence
encryption-policy honouring, retest-note redaction, structured ledger outcome on
invalid bytes, and CLI strict-by-default. Verified: 196 tests pass (incl. the 18
independent), ~91% coverage, ruff/mypy/bandit clean, 18/18 green against a freshly
installed 0.7.2 wheel. The suite is kept in the repo as permanent regression
protection. No remaining failures.

## Phase 1 — reliability (target 0.2.1) — ✅ complete & verified
- ✅ 2.1 Authorization persistence: lossless, versioned serialization; structured
  windows; legacy migration; newer-schema rejection. Tests:
  `test_authorization_persistence.py`.
- ✅ 2.2 Strict-mode enforcement with typed `AuthorizationError`; restrictive
  default for new engagements. Tests: `test_authorization_validation.py`.
- ✅ 2.3 Emergency-stop consistency: disk-authoritative, operator/reason/timestamp
  recorded, missing state never grants access. Tests: `test_emergency_stop_sync.py`.
- ✅ 2.4 Ledger integrity: structured `LedgerState`, disk-read verification,
  malformed reporting, advisory locking, disk-truth prev-hash. Tests:
  `test_ledger_reliability.py`, `test_ledger_concurrency.py`.
- ✅ 2.5 Engagement isolation: permanent `engagement_id`, independent session ids,
  no init-over-existing, atomic manifest, mixing flagged. Tests:
  `test_engagement_isolation.py`.
- ✅ 2.6 Date/timezone correctness: naive→UTC, boundaries, deterministic clocks.
  Tests: `test_authorization_timezones.py`.
- ✅ 2.7 Unknown ≠ INFO 0/100 across text/MD/HTML. Tests: `test_unknown_display.py`.
- ✅ `rox --version`; removed the author placeholder TODO.

**Gate after Phase 1:** 104 tests pass · ~88% coverage · ruff/mypy/bandit clean ·
builds to wheel+sdist. (Confirm the live numbers in the final report.)

## Phase 2 — Evidence management (target 0.3.0) — ✅ complete & verified
`roxlib/evidence/` — `models`, `integrity` (streamed SHA-256), `redaction`,
`retention`, `export` (portable zip), `vault`. `eng.evidence` + `eng.add_evidence`
(logs an `evidence_added` ledger entry). Provenance, integrity verify, dedup,
filename sanitisation, optional Fernet encryption (`roxlib[vault]`), redaction on
export, retention queries, portable archive, and `rox evidence` CLI.
Tests: `test_evidence_vault.py`, `test_evidence_encryption.py`,
`test_evidence_redaction.py`.

## Phase 3 — Cleanup accountability (target 0.4.0) — ✅ complete & verified
`roxlib/cleanup/` — `models` (CleanupItem/CleanupStatus), `tracker`. `eng.cleanup`
+ `eng.register_cleanup` + `eng.close()`. Lifecycle pending→restored→verified or
waived; `verify_required` items stay outstanding until verified; optional items
never block. `eng.close()` refused while mandatory items are outstanding;
`close(force=True, reason=...)` records `engagement_closed_with_exceptions`. Every
transition mirrored to the ledger; id prefix lookup. `rox cleanup` + `rox
engagement close` CLI. Tests: `test_cleanup_tracker.py`, `test_engagement_close.py`.

## Phase 4 — Finding management (target 0.5.0) — ✅ complete & verified
`roxlib/findings/` — `models` (Severity/FindingStatus/Finding/RetestResult),
`store`. `eng.findings` + `eng.add_finding` + `eng.link_evidence` +
`eng.retest_finding`. Severity ranking, status lifecycle, dedup-by-merge,
two-way evidence links (finding↔vault), retest tracking, optional CVSS/CWE,
summary() findings counts, ledger events, id prefix lookup. `rox finding` CLI.
Tests: `test_findings.py`, `test_findings_integration.py`.

## Phase 5 — Reporting (target 0.6.0) — ✅ complete & verified
`roxlib/reporting/` — `data` (collector), `render` (JSON/Markdown/HTML for
executive + technical). `eng.report()` / `eng.export_report()` (format inferred
from extension; logs `report_exported`). Executive hides hashes/ledger; technical
is the full record with evidence links. Redaction of free text via the evidence
redactor. `rox report` CLI. Tests: `test_reporting.py`.
Still optional/pending for a later pass: CSV/PDF/DOCX exporters.

## Phase 6 — Collaboration/handover (target 0.7.0) — ✅ complete & verified
`roxlib/collaboration/` — `handover` (build + format). `assignee` on findings &
cleanup; `eng.assign_finding` / `eng.assign_cleanup` / `eng.set_operator`;
`eng.handover()` / `eng.handover_data()` group open work by owner, flag
unassigned, surface emergency-stop + ledger status, with redaction. `rox
handover` + `finding/cleanup assign` CLI. Tests: `test_collaboration.py`.

## Cross-cutting — 🟡 partial
- CLI: `engagement`/`evidence`/`findings`/`cleanup`/`report`/`doctor` hierarchy,
  JSON output, documented exit codes — 🟡 (engagement + `--version` done; rest pending).
- CI: Windows + macOS matrix — ✅ (Linux 3.9–3.13; Windows + macOS on 3.11/3.13).
  pip-audit, SBOM/attestation — ⬜ pending.
- Docs: `docs/` set + README positioning — ✅ (14 guides under `docs/`, linked
  from the README).
- Coverage: ~91% (target 95%) — 🟡 close; CLI + library branches well covered.
- Architecture: move into `core/` etc. subpackages — ⬜ pending (kept flat for 0.2.1
  to avoid churn during reliability fixes).

## Out of scope (by policy)
- ⛔ Exploitation, credential attacks, persistence, detection evasion, offensive
  automation. roxlib stays an authorized-engagement administration + advisory tool.

## Notes / honesty
- Not published to PyPI yet (metadata ready; publish is an explicit maintainer step).
- The hash chain is tamper-evidence of the local file, not a signature.
- Concurrency locking is a same-host advisory lock, best-effort (never deadlocks).
