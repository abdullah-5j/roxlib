# Releasing veroxlib

Releases are automated by [`.github/workflows/release.yml`](.github/workflows/release.yml)
using **PyPI Trusted Publishing (OIDC)** — no API tokens are stored.

## One-time setup (maintainer)

1. On <https://pypi.org/manage/account/publishing/>, add a **pending**
   GitHub Actions trusted publisher:

   | Field | Value |
   | --- | --- |
   | PyPI Project Name | `veroxlib` |
   | Owner | `abdullah-5j` |
   | Repository | `veroxlib` |
   | Workflow | `release.yml` |
   | Environment | `pypi` |

   (Repeat on <https://test.pypi.org/> with environment `testpypi` for dry runs.)

2. In **Settings → Environments**, create `pypi` (add a required reviewer so a
   human approves each publish) and `testpypi`.

## Cutting a release

1. Bump `__version__` in `veroxlib/__init__.py` and update `CHANGELOG.md`.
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
