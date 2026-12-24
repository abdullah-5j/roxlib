<h1 align="center">veroxlib</h1>

<p align="center"><b>The offline Python SDK for running authorized red-team engagements.</b><br>
Enforce scope · forecast detection before you act · keep a tamper-evident record.</p>

<p align="center">
<a href="https://github.com/abdullah-5j/veroxlib/actions/workflows/ci.yml"><img src="https://github.com/abdullah-5j/veroxlib/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
<a href="https://pypi.org/project/veroxlib/"><img src="https://img.shields.io/pypi/v/veroxlib.svg" alt="PyPI"></a>
<img src="https://img.shields.io/badge/python-3.9%E2%80%933.13-blue.svg" alt="Python 3.9-3.13">
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="MIT License"></a>
</p>

> ⚠️ **Authorized use only, and advisory by design.** Verox is a planning aid: it
> reports what is *loud*. It **executes nothing** and **generates no evasion or
> bypass payloads** — which is also why it works as a purple-team bridge. Use it
> only in support of authorized testing. Set `VEROX_NO_BANNER=1` to silence the
> CLI notice.

---

## What it does

You hand Verox a *planned* action — an ATT&CK technique id or a modeled command —
and, before you run it, it tells you:

- the **telemetry** that action emits (Sysmon / Windows Security event IDs),
- which **detection rules** would likely fire (bundled seed rules, or your own
  **SigmaHQ** ruleset),
- an **explainable** 0–100 **detectability score** (every point attributed),
- the **loudest indicator**, and **quieter alternatives** to the same objective.

It models **behavior → ATT&CK data components → concrete telemetry → detections** —
it does **not** string-match attacker-controlled command flags (which is trivially
evaded), so the forecast reflects what the action *actually generates*.

```python
import veroxlib

fc = veroxlib.forecast("T1003.001")                     # LSASS dump
print(fc.level, fc.score)                             # -> high 59
for r in fc.matched_rules:
    print(r.level, r.title, "::", r.why)
for a in fc.alternatives:
    print(a.option, f"(~{a.expected_delta})")

veroxlib.forecast(command=r"wevtutil cl Security").level # -> 'critical'
veroxlib.forecast("ipconfig /all").level                 # -> 'info' (quiet)
```

## Manage an engagement

veroxlib wraps the administrative lifecycle of an authorized op — scope, OPSEC
pre-flight, and an accountable record — entirely offline:

```python
from veroxlib import Engagement

eng = Engagement.create(
    "Project Phoenix", client="Example Corp", operator="abdullah",
    scope=["*.example.com", "10.0.0.0/8"],   # authorized assets
    exclusions=["vpn.example.com"],          # explicit out-of-scope (overrides assets)
    expires="2026-12-31",                    # authorization window
    workdir="./phoenix",
)

eng.authorize("api.example.com")     # raises ScopeError if out of scope / expired / stopped
fc = eng.forecast("T1003.001")       # OPSEC pre-flight — also recorded to the ledger
eng.record_operation("ran recon", target="api.example.com")
eng.emergency_stop(reason="client paused")   # kill switch: all checks fail until resume()
eng.verify()                         # the operation ledger's hash chain is intact
```

The **Authorization** enforces assets + exclusions + expiry + testing windows +
an emergency stop, and logs every scope change. The **operation ledger** is
hash-chained and fsync-durable, so the engagement is a reproducible, tamper-evident
record. From the CLI:

```bash
verox engagement new ./phoenix --name "Project Phoenix" --scope "*.example.com" --exclude vpn.example.com --expires 2026-12-31
verox engagement show ./phoenix
verox engagement stop ./phoenix --reason "client paused"
verox engagement verify ./phoenix
```

## Install

```bash
pip install veroxlib                 # core engine (dependency-free, offline)
pip install "veroxlib[sigma]"        # + import your own SigmaHQ rule directory
```

The core ships a **curated knowledge pack** (ATT&CK data-component → Sysmon/Security
event mappings following the Center for Threat-Informed Defense sensor mappings,
plus seed detection rules). No network, no heavy deps.

## CLI

```bash
verox forecast T1003.001                     # human-readable forecast
verox forecast "reg save hklm\sam out.hiv"   # classify a command, then forecast
verox forecast T1003.001 --ruleset ./sigma   # match against YOUR Sigma rules
verox forecast T1070.001 --json --out-html report.html --out-navigator layer.json
verox plan actions.txt --ledger ops.jsonl    # forecast a list; record each
verox techniques                             # list covered techniques
verox verify-ledger ops.jsonl                # prove the op log wasn't altered
```

### Bring your own detections

`--ruleset ./path/to/sigma` imports a SigmaHQ rule directory (via the `[sigma]`
extra) and matches rules by their `attack.tXXXX` tags, so the forecast reflects
**your** detection coverage — a real OPSEC answer for a specific SOC, and a
coverage-gap view for the blue team.

### Reproducible operation ledger

Every forecast can be appended to an append-only, **hash-chained** JSONL ledger
(`--ledger`). `verox verify-ledger` recomputes the chain and reports `INTACT` or
`TAMPERED` — turning an engagement into an auditable, reproducible record.

### ATT&CK Navigator

`--out-navigator layer.json` writes a layer scoring techniques by predicted
detectability, to visualise where you're loud across the matrix.

## How the score works (and its limits)

The score is a **relative loudness estimate, not a probability.** Matched rules
contribute by severity with diminishing returns (a pile of low rules can't
dominate), plus a bonus for the loudest inherent indicator. Everything is in
`forecast.score_breakdown`, so the number is always explainable. It is calibrated
conservatively and is only as complete as the ruleset you point it at — an action
with no matching rule is reported quietly and honestly, not guessed.

## Coverage

- **Windows** (`--platform windows`, default): ~50 techniques across all ten
  ATT&CK tactics, ~44 seed rules, telemetry modeled on Sysmon / Windows Security
  events (CTID sensor mappings).
- **Linux** (`--platform linux`): ~18 techniques, telemetry modeled on **auditd**
  record types and **Sysmon-for-Linux** events.

The packs are a **curated seed**, designed to be extended; point `--ruleset` at a
real Sigma rule directory for production detection coverage. Cloud audit logs and
an infrastructure-exposure pillar are on the roadmap.

## Knowledge base (`verox kb`)

Extend coverage from authoritative sources:

```bash
verox kb coverage --ruleset ./sigma         # which pack techniques YOUR Sigma rules cover
verox kb coverage --attack                  # % of all ATT&CK the pack covers (needs [attack])
verox kb scaffold new_pack.json --platform windows   # generate a pack skeleton from ATT&CK
```

`pip install "veroxlib[attack]"` enables pulling live MITRE ATT&CK (via
`attackcti` / `mitreattack-python`); the core engine stays offline.

## Design posture

- **Advisory & safe:** reports loudness; no execution, no evasion payloads.
- **Data-grounded & explainable:** MITRE ATT&CK + CTID sensor mappings + Sigma;
  every forecast shows its reasoning.
- **Honest about unknowns:** an unrecognised action returns "unknown", never a
  fabricated score.
- **Composable:** typed (`py.typed`), importable by any workflow or C2 wrapper.

## Development

```bash
pip install -e ".[dev,sigma]"
pytest --cov=veroxlib --cov-report=term-missing   # 57 tests, ~90% coverage
ruff check .      # clean
mypy              # clean
bandit -r veroxlib -ll   # clean
```

MIT licensed. See [LICENSE](LICENSE). Not affiliated with MITRE, SpecterOps, or
SigmaHQ; it builds on their open data/specifications.
