# Releasing roxlib

Releases are automated by [`.github/workflows/release.yml`](.github/workflows/release.yml)
using **PyPI Trusted Publishing (OIDC)** — no API tokens are stored.

## Trusted publishers & environments (already configured)

These exist for this project and do **not** need recreating:

| Registry | Publisher (Project / Owner / Repo / Workflow / Environment) | GitHub environment |
| --- | --- | --- |
| PyPI (prod) | `roxlib` / `abdullah-5j` / `roxlib` / `release.yml` / `pypi` | `pypi` — **required reviewer** (human approval gate) |
| TestPyPI | `roxlib` / `abdullah-5j` / `roxlib` / `release.yml` / `testpypi` | `testpypi` |

The table is kept for reference (e.g. recreating the setup elsewhere). To add a
publisher: <https://pypi.org/manage/account/publishing/> and
<https://test.pypi.org/manage/account/publishing/>; environments live under repo
**Settings → Environments**. Do not broaden the publish jobs' permissions or remove
the production reviewer gate.

## Cutting a release (PR-first — the verified process)

This is the single source of truth; the steps below are exactly how 0.7.9 shipped
(TestPyPI rehearsal → production PyPI, both via Trusted Publishing).

1. **Prepare on a `review/<version>` branch.** Bump `__version__` in
   `roxlib/__init__.py`, move the `## [Unreleased]` notes under a `## [X.Y.Z]`
   heading in `CHANGELOG.md`, commit locally.
2. **Push the review branch and let CI go green** — the full matrix
   (Windows/Linux/macOS + packaging/ruff/mypy/bandit + the Distribution job) before
   touching `main`.
3. **TestPyPI rehearsal (optional but recommended).** Ensure the `testpypi`
   environment's deployment-branch policy **includes the review branch**, then
   **Actions → Release → Run workflow** with branch = the review branch and
   `target = testpypi`. Verify by re-hashing the published wheel/sdist against the
   TestPyPI JSON API and installing into a clean venv from TestPyPI.
4. **Land on `main` via a PR** so CodeQL and CI run in the `main` context; merge
   with a merge commit.
5. **Tag + Release.** Annotated tag at the exact merged commit, pushed, then a
   GitHub Release from that tag:
   ```bash
   git tag -a vX.Y.Z -m "release: X.Y.Z"   # at the merged commit
   git push origin vX.Y.Z
   ```
   Publishing the Release triggers `publish-pypi`; a reviewer approves the `pypi`
   deployment in the Actions UI.
6. **Post-publish verification.** Re-hash the PyPI artifacts against the PyPI JSON
   API and install `roxlib==X.Y.Z` into a clean venv outside any checkout; confirm
   `rox --version` and `import roxlib`.
7. **Cleanup.** Delete the merged `review/<version>` branch and update the
   `testpypi` environment's branch policy (see below).

### Registry reservation semantics (important)

- **Production PyPI:** a **filename is never reusable** once uploaded — a failed or
  yanked upload still burns that filename. The project name stays registered to the
  project and is not auto-released, but this is **not an absolute permanent claim**:
  PyPI can reclaim or transfer an inactive/abandoned name under its PEP 541
  name-retention policy.
- **Filename reuse vs. multiple files per release:** "never reusable" applies to a
  specific filename, not to the release. One release normally uploads **several
  distinct files** — an sdist (`roxlib-X.Y.Z.tar.gz`) plus one or more wheels
  (`roxlib-X.Y.Z-py3-none-any.whl`) — and that is fine because each filename is
  unique. What PyPI rejects is re-uploading the *same* filename (e.g. rebuilding
  and pushing an identical `…tar.gz` after a fix); that requires a new version.
- **TestPyPI:** the same no-filename-reuse rule applies **while a release exists**,
  but TestPyPI **periodically prunes** projects and releases, so a name/version
  there is **not a permanent reservation** — treat TestPyPI as disposable and never
  rely on it to hold a name.
- Because prod and TestPyPI artifacts are built by **separate runs**, their hashes
  differ — always compare each against *its own* registry, never against each other.

### Deployment environment refs — rotate per release (maintainer approval required)

The `pypi` and `testpypi` GitHub environments each pin an **exact** deployment ref,
so they must be rotated to the release being shipped. Do not confirm the live
values from this document — read them with
`gh api repos/<owner>/<repo>/environments/<env>/deployment-branch-policies`.

For a release `X.Y.Z` (replace the placeholders with the real version, e.g.
`review/0.7.11` and `v0.7.11`), a maintainer should approve the following before
shipping — add the new exact ref **then** remove the previous one, so the allow-list
is never empty (an empty custom policy is treated as unrestricted):

| Environment | Set (exact ref) | Then remove | Purpose |
| --- | --- | --- | --- |
| `testpypi` | branch **`review/X.Y.Z`** (create the branch first) | the prior `review/*` entry | allow the next rehearsal dispatch |
| `pypi` | tag **`vX.Y.Z`** | the prior `v*` tag entry | allow the next Release to deploy |

Use **exact** refs — never a `review/*` or `v*` wildcard — and keep the `pypi`
**required reviewer** in place; these changes only rotate the specific ref.

### A note for users on PEP 668 systems

Kali/Debian/Ubuntu may reject a bare `pip install roxlib` with
`externally-managed-environment`. The README documents the supported fixes (venv or
pipx). **Never** suggest `sudo pip`, `pip --user`, or `--break-system-packages`.
