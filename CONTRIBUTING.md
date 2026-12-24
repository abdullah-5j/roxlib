# Contributing to veroxlib

Thanks for your interest! `veroxlib` is advisory security tooling — contributions
should support authorized testing and defensive/purple-team use, never evasion or
unauthorized access.

## Dev setup

```bash
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev,sigma]"
pre-commit install
```

## Quality gates (all run in CI)

```bash
ruff check .            # lint
mypy                    # type-check (clean)
pytest --cov=veroxlib   # tests, 80% floor
bandit -r veroxlib -ll  # SAST
```

## Extending the knowledge pack

The curated packs live in `veroxlib/knowledge/` (`pack.json` = Windows,
`pack_linux.json` = Linux). A technique entry needs: `name`, `tactic`,
`data_components` (keys defined in `data_components`), `indicators` (with a
`loudness`), `command_patterns` (behavior signatures, **not** attacker-controlled
substrings), and optional `alternatives`. Add seed `rules` tagged with the
technique id. Use `verox kb scaffold` to generate a starting point from ATT&CK,
then curate it.

Keep the design honest: model telemetry, don't string-match; an unrecognised
action must return "unknown" rather than a guessed score; scoring stays
explainable (every point attributed).

## PRs

Branch off `main`, add tests for new behaviour, keep `ruff`/`mypy`/`bandit`
clean, and add a `CHANGELOG.md` entry under `[Unreleased]`.
