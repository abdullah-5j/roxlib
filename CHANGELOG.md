# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-24

Repositioned as **the offline SDK for running authorized red-team engagements**,
with detection forecasting kept first-class as the OPSEC pre-flight.

### Added
- **`Engagement`** (`veroxlib.Engagement`): the engagement spine — name/client/
  operator/authorization metadata, an operation ledger, a Foresight pre-flight
  (`engagement.forecast(...)` forecasts **and** records), scope-enforced
  `record_operation`, `emergency_stop`/`resume`, and save/load persistence under a
  working directory.
- **`Authorization`** (`veroxlib.Authorization`): hardened scope — authorized
  assets, explicit **exclusions** (which override assets), engagement **expiry**,
  approved **testing windows** (e.g. `Mon-Fri 18:00-06:00`, overnight-aware), an
  **emergency stop**, strict validation, and an append-only scope-change history.
- **Ledger hardening**: records are now written with `flush()` + `os.fsync()` for
  durability; a shared `_commit` path; and a `record_event` for non-forecast
  engagement events (operations, stop/resume).
- **CLI**: `verox engagement new|show|stop|resume|verify`.

### Changed
- Package description/README reframed around engagement management; Foresight is
  now presented as the OPSEC pre-flight within an engagement.

## [0.1.0] - 2026-12-24

Initial release — Verox Foresight, pre-execution detection forecasting.

### Added
- **Forecast engine** (`veroxlib.forecast`): a planned action (ATT&CK technique id or
  a modeled command) → emitted telemetry, matched detection rules, an explainable
  0–100 detectability score, the loudest indicator, and quieter alternatives.
- **Telemetry modeling** from ATT&CK data components → Sysmon / Windows Security
  event IDs (following the Center for Threat-Informed Defense sensor mappings) —
  behavior-based, not command-string matching.
- **Behavior classifier**: maps a command to technique(s) by curated signatures;
  an unrecognised action returns an honest "unknown".
- **Detection matching**: bundled **verox-seed** rules plus an optional importer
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
- **Engagement scope guard** (`veroxlib.scope`) shared across the Verox suite.
- **CLI** (`verox`): `forecast`, `plan`, `techniques`, `verify-ledger`.
- Typed (`py.typed`), 45 tests (~91% coverage), `ruff` / `mypy` / `bandit` clean.

- **Linux coverage** (`platform="linux"` / `--platform linux`): a second curated
  pack (~18 techniques) modeling **auditd** record types and **Sysmon-for-Linux**
  events; telemetry events now carry int (Sysmon/Security) or string (auditd) ids.
- **Knowledge-base tooling** (`veroxlib.kb` / `verox kb`): ATT&CK coverage
  analysis, Sigma-ruleset coverage, and a pack scaffolder that pulls full MITRE
  ATT&CK (via the `[attack]` extra) and normalises data components to Verox's
  telemetry map.
- **CI/CD**: GitHub Actions CI (ruff, mypy, pytest matrix 3.9–3.13, bandit,
  packaging), CodeQL, Dependabot, pre-commit, and a Trusted-Publishing release
  workflow (see `RELEASING.md`).

### Notes
- Cloud audit logs and an infrastructure-exposure pillar are roadmap.
- The score is a relative loudness estimate, not a probability.

[0.1.0]: https://example.com/verox
