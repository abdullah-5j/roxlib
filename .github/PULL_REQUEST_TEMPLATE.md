<!--
  roxlib is advisory tooling for authorized security work. Contributions must
  support authorized testing and defensive/purple-team use — never evasion,
  exploitation, payload generation, or unauthorized access.
-->

## Summary

<!-- What does this PR change, and why? -->

## Related issues

<!-- e.g. Closes #123 -->

## Type of change

- [ ] Bug fix (no API change)
- [ ] Documentation / packaging / CI
- [ ] New feature (non-breaking)
- [ ] Other (describe below)

## Checklist

- [ ] Branched off `main`; focused, minimal change.
- [ ] Added/updated tests for new behavior.
- [ ] `ruff check .`, `mypy`, `pytest`, and `bandit -r roxlib -ll` pass locally.
- [ ] Updated `CHANGELOG.md` under **[Unreleased]** if user-facing.
- [ ] Kept the design honest: model telemetry (don't string-match), unknown
      actions return "unknown", scoring stays explainable.
- [ ] **No new mandatory runtime dependencies** (extras are fine).
- [ ] No breaking public API changes (or clearly called out above).

## Safety acknowledgment

- [ ] This PR contains **no real credentials, client data, evidence files, or
      confidential engagement information** — only synthetic or redacted examples.
- [ ] This change supports **authorized** security use; it adds no evasion,
      exploitation, or payload-generation capability.
