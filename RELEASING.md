# Releasing roxlib

Releases are automated by [`.github/workflows/release.yml`](.github/workflows/release.yml)
using **PyPI Trusted Publishing (OIDC)** — no API tokens are stored.

## One-time setup (maintainer)

1. On <https://pypi.org/manage/account/publishing/>, add a **pending**
   GitHub Actions trusted publisher:

   | Field | Value |
   | --- | --- |
   | PyPI Project Name | `roxlib` |
   | Owner | `abdullah-5j` |
   | Repository | `roxlib` |
   | Workflow | `release.yml` |
   | Environment | `pypi` |

   (Repeat on <https://test.pypi.org/> with environment `testpypi` for dry runs.)

2. In **Settings → Environments**, create `pypi` (add a required reviewer so a
   human approves each publish) and `testpypi`.

## Cutting a release

1. Bump `__version__` in `roxlib/__init__.py` and update `CHANGELOG.md`.
2. Commit, tag, push:

   ```bash
   git tag -a v0.1.0 -m "release: 0.1.0"
   git push origin v0.1.0
   ```

3. Create a GitHub Release from that tag — publishing it triggers the workflow
   and uploads to PyPI after the `pypi` environment is approved.

### Dry run

**Actions → Release → Run workflow → `testpypi`** builds and publishes to
TestPyPI without cutting a release.

## Verified process & lessons (from the 0.7.9 release)

The 0.7.9 release went out via TestPyPI rehearsal → production PyPI, both through
Trusted Publishing. Points worth repeating:

1. **Stabilise on a `review/<version>` branch first.** Push the candidate there and
   let the full CI matrix (Windows/Linux/macOS + packaging/ruff/mypy/bandit) go
   green before touching `main`.
2. **TestPyPI rehearsal.** Add the TestPyPI pending publisher (environment
   `testpypi`) and a GitHub `testpypi` environment whose deployment-branch policy
   **includes the review branch**, then dispatch `Release → testpypi` from that
   branch. Verify by re-hashing the published wheel/sdist against the TestPyPI JSON
   API and installing into a clean venv from TestPyPI.
   - A TestPyPI version can be uploaded **only once** — it is permanently reserved.
3. **Land on `main` via PR** so CodeQL and CI run in the `main` context; merge with
   a merge commit.
4. **Production `pypi` environment.** Create it with a **required reviewer**
   (human approval gate) and, critically, a deployment-branch policy that allows
   the **tag** (type `tag`, pattern `v*`) — a published Release triggers the
   workflow on the *tag* ref, so a `main`-only rule blocks it.
5. **Cut the release.** Annotated tag `vX.Y.Z` at the exact merged commit, push it,
   create the GitHub Release from that tag. Publishing the Release triggers
   `publish-pypi`; a reviewer approves the `pypi` deployment in the Actions UI.
6. **Post-publish verification.** Re-hash the PyPI artifacts against the PyPI JSON
   API and install `roxlib==X.Y.Z` into a clean venv outside any checkout; confirm
   `rox --version` and `import roxlib`.
   - Production and TestPyPI artifacts are built by separate runs, so their hashes
     differ — compare each against its own registry, not against each other.
7. **Cleanup.** After merge, the `review/<version>` branch can be deleted; remove
   its now-stale entry from the `testpypi` environment's branch policy (or use a
   `review/*` pattern to avoid per-release edits).

### A note for users on PEP 668 systems

Kali/Debian/Ubuntu may reject a bare `pip install roxlib` with
`externally-managed-environment`. The README documents the supported fixes (venv or
pipx). **Never** suggest `sudo pip` or `--break-system-packages`.
