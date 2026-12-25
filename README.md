<h1 align="center">roxlib</h1>

<p align="center"><b>The offline Python SDK for running authorized red-team engagements.</b><br>
Enforce scope · forecast detection before you act · keep a tamper-evident record.</p>

<p align="center">
<a href="https://github.com/abdullah-5j/roxlib/actions/workflows/ci.yml"><img src="https://github.com/abdullah-5j/roxlib/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
<a href="https://pypi.org/project/roxlib/"><img src="https://img.shields.io/pypi/v/roxlib.svg" alt="PyPI"></a>
<img src="https://img.shields.io/badge/python-3.9%E2%80%933.14-blue.svg" alt="Python 3.9-3.14">
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="MIT License"></a>
</p>

> ⚠️ **Authorized use only, and advisory by design.** Roxlib is a planning aid: it
> reports what is *loud*. It **executes nothing** and **generates no evasion or
> bypass payloads** — which is also why it works as a purple-team bridge. Use it
> only in support of authorized testing. Set `ROX_NO_BANNER=1` to silence the
> CLI notice.

---

## What it does

You hand Roxlib a *planned* action — an ATT&CK technique id or a modeled command —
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
import roxlib

fc = roxlib.forecast("T1003.001")                     # LSASS dump
print(fc.level, fc.score)                             # -> high 59
for r in fc.matched_rules:
    print(r.level, r.title, "::", r.why)
for a in fc.alternatives:
    print(a.option, f"(~{a.expected_delta})")

roxlib.forecast(command=r"wevtutil cl Security").level # -> 'critical'
roxlib.forecast("ipconfig /all").level                 # -> 'info' (quiet)
```

## Manage an engagement

roxlib wraps the administrative lifecycle of an authorized op — scope, OPSEC
pre-flight, and an accountable record — entirely offline:

```python
from roxlib import Engagement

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
an emergency stop, and logs every scope change. The **operation ledger** is an
append-only, hash-chained JSONL log: appends are serialized by an OS-level lock,
and the existing chain is validated before each write, so a damaged ledger is
refused rather than silently continued. Each record is flushed and then `fsync`-ed
on a best-effort basis; if that final sync cannot be confirmed, the write raises
`LedgerDurabilityError` — the write and flush returned, so the row may be present,
but its durability across a crash or device error is unconfirmed. A successful
`verify` only checks that the readable on-disk contents form an intact chain, so
the guidance is to reopen and reconcile rather than re-append. The result is a
reproducible, tamper-evident record. From the CLI:

```bash
rox engagement new ./phoenix --name "Project Phoenix" --scope "*.example.com" --exclude vpn.example.com --expires 2026-12-31
rox engagement show ./phoenix
rox engagement stop ./phoenix --reason "client paused"
rox engagement verify ./phoenix
```

## Evidence vault

A local, offline evidence store with provenance and integrity. Nothing is ever
collected automatically — evidence is only what you explicitly add.

```python
ev = eng.add_evidence(
    "screenshot.png", description="admin panel",
    classification="confidential", tags=["web", "auth"],
)
ev.sha256                               # integrity hash (plaintext)
eng.evidence.verify(ev.id)              # recompute from disk; detects tamper / missing
eng.evidence.relate_finding(ev.id, "F-001")
eng.evidence.archive("phoenix-evidence.zip")   # portable, self-describing bundle
```

Every item carries operator, timestamp, size, content type, SHA-256 and a
classification; identical content is **deduplicated** (stored once); odd or
hostile filenames are sanitised; and `add_evidence` appends an `evidence_added`
entry to the hash-chained ledger. Optional at-rest encryption needs the `vault`
extra (`pip install roxlib[vault]`) and an operator-held key. Export can redact
secrets/PII (`export_file(..., redact=True)`). From the CLI:

```bash
rox evidence add ./phoenix screenshot.png --description "admin panel" --classification confidential --tag web
rox evidence list ./phoenix
rox evidence verify ./phoenix
```

## Cleanup accountability

Register every authorized temporary change you make, and the engagement stays
**open** until each one is restored/verified or explicitly waived.

```python
item = eng.register_cleanup("added svc-test account", change_type="account", target="svc-test")
# ... later, once reverted ...
eng.cleanup.restore(item.id, by="abdullah")
eng.close()                               # refused (EngagementError) while anything mandatory is outstanding
```

Items move **pending → restored → verified**, or are **waived** with a reason
(the client accepts a residual change). Optional items never block; an item that
needs independent confirmation (`verify_required=True`) stays outstanding until
verified. Every transition is mirrored to the hash-chained ledger. From the CLI:

```bash
rox cleanup register ./phoenix --description "added svc-test account" --change-type account
rox cleanup restore ./phoenix <id>
rox cleanup summary ./phoenix
rox engagement close ./phoenix            # or: --force --reason "client accepted residual"
```

```
ENGAGEMENT CLEANUP SUMMARY

Registered changes        3
Restored                  2
Verified                  1
Waived                    0
Pending                   1
Requires verification     0

Engagement closure      BLOCKED
```

## Findings

Track findings with severity and a status lifecycle, link them to evidence,
and record retests. Repeat reports of the same issue are **merged**, not
duplicated.

```python
f = eng.add_finding("Excessive privileges", severity="high", affected="dc01",
                    recommendation="apply least privilege", cvss=7.1, cwe="CWE-269")
eng.link_evidence(f.id, ev.id)            # two-way link with the evidence vault
eng.retest_finding(f.id, "remediated", by="abdullah")   # -> status REMEDIATED
```

Severity runs `info → critical`; status runs `open → confirmed → remediated`
(plus `accepted_risk` / `false_positive`). Every change is mirrored to the
hash-chained ledger, and `eng.summary()["findings"]` gives counts by severity
and status. From the CLI:

```bash
rox finding add ./phoenix --title "Excessive privileges" --severity high --affected dc01
rox finding link ./phoenix <id> --evidence <evidence-id>
rox finding retest ./phoenix <id> --outcome remediated
rox finding list ./phoenix
```

## Reports

Turn the whole engagement record — authorization, findings, evidence, cleanup and
ledger — into a deliverable, for either an executive or a technical audience, in
JSON, Markdown or HTML.

```python
md = eng.report(fmt="markdown", audience="executive")        # posture at a glance
eng.export_report("phoenix-technical.html", audience="technical", redact=True)
```

The **executive** report shows severity counts, the critical/high findings and
cleanup closure state (no hashes, no raw detail); the **technical** report is the
full record with evidence links, the evidence inventory, cleanup items,
authorization and ledger integrity. `redact=True` scrubs secrets/PII from free
text, and evidence blobs are never embedded — only metadata. Exporting records a
`report_exported` entry in the ledger. From the CLI:

```bash
rox report ./phoenix --audience executive
rox report ./phoenix --audience technical --redact --out phoenix-technical.html
```

## Collaboration & handover

Assign findings and cleanup to operators, change the lead on a shift change, and
produce a handover summary for whoever picks the engagement up next.

```python
eng.assign_finding(f.id, "sara")
eng.assign_cleanup(c.id, "omar")
eng.set_operator("sara")                  # new lead operator (logged)
print(eng.handover())                     # who owns what, what's unassigned, what's open
```

The handover groups open findings by assignee and outstanding cleanup by owner,
flags how much is unassigned, and surfaces emergency-stop and ledger status —
with optional redaction. From the CLI:

```bash
rox finding assign ./phoenix <id> --to sara
rox cleanup assign ./phoenix <id> --to omar
rox handover ./phoenix
```

## Documentation

Full guides live in [`docs/`](docs/README.md): getting started, architecture,
authorization, engagement, evidence, cleanup, findings, reporting, collaboration,
foresight, the CLI reference, privacy, migrations and troubleshooting.

## Install

roxlib needs **Python 3.9+**. The core engine is dependency-free and offline.
Install it inside a **virtual environment** (recommended for any use), or via
**pipx** if you only want the `rox` CLI. A venv isn't strictly required — roxlib
installs into any environment you control — but it's the safest default and avoids
the PEP 668 `externally-managed-environment` error on Debian/Kali. Both are shown
below — pick one, and avoid installing into the system Python.

### Virtual environment (recommended, all platforms)

A venv is an isolated Python for one project; once activated, `python`, `pip` and
`rox` all resolve to that environment.

**Linux / macOS**
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install roxlib
```

**Windows (PowerShell)** — activate with an explicit relative path:
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install roxlib
```

Verify inside the activated venv (same interpreter for the CLI and for imports):
```bash
rox --version
python -m pip show roxlib
python -c "import roxlib; print(roxlib.__version__)"
python -c "from roxlib import Engagement; print('ok')"
```

### Kali / Debian / Ubuntu (PEP 668)

On these systems the system Python is *externally managed*, so a bare `pip install`
fails with `error: externally-managed-environment`
([PEP 668](https://peps.python.org/pep-0668/)). **Never** use `sudo pip`,
`pip --user`, or `--break-system-packages` — they can corrupt system packages.
Install the OS packages for your chosen method, then use a venv or pipx:

```bash
# For a virtual environment:
sudo apt install python3-venv python3-pip
# For pipx:
sudo apt install pipx
```

Then follow the venv steps above, or the pipx steps below.

### pipx (CLI-only)

[pipx](https://pipx.pypa.io) installs a CLI into its own isolated environment,
**per-user by default**, and puts `rox` on your `PATH` without touching system
packages. Use pipx when you only want the **`rox` command**; use a venv when you
want to **`import roxlib`** in your own code (pipx's environment is not on your
import path).

```bash
pipx ensurepath
pipx install roxlib
```

Verify a pipx install via the CLI only (there is no importable package on your
path):
```bash
rox --version
```

Add an extra to a pipx install with: `pipx install "roxlib[sigma]"`.

### Optional extras

The core is dependency-free; extras pull in only what they need (install them the
same way, inside your venv or via pipx):

```bash
python -m pip install "roxlib[sigma]"    # import your own SigmaHQ rule directory (pyyaml)
python -m pip install "roxlib[attack]"   # pull live MITRE ATT&CK (mitreattack-python)
python -m pip install "roxlib[vault]"    # encrypted evidence vault (cryptography)
python -m pip install "roxlib[sigma,vault]"   # combine extras
```

The core ships a **curated knowledge pack** (ATT&CK data-component → Sysmon/Security
event mappings following the Center for Threat-Informed Defense sensor mappings,
plus seed detection rules). No network, no heavy deps.

### Upgrade / uninstall

```bash
python -m pip install --upgrade roxlib   # in a venv
python -m pip uninstall roxlib           # in a venv
pipx upgrade roxlib                       # if installed with pipx
pipx uninstall roxlib
```

### Troubleshooting

| Symptom | Fix |
| --- | --- |
| `error: externally-managed-environment` (PEP 668) | Use a **venv** or **pipx** (above). Never `sudo pip`, `pip --user`, or `--break-system-packages`. |
| `rox: command not found` after pipx install | Run `pipx ensurepath`, then open a new shell. In a venv, make sure it's **activated**. |
| `No module named roxlib` | You're using a different interpreter than the install. Activate the venv and use its `python`. (pipx installs the CLI only — not an importable package.) |
| `python3 -m venv` fails on Debian/Kali | `sudo apt install python3-venv python3-pip`. |
| Want encryption but hit a `cryptography` error | Install the extra: `python -m pip install "roxlib[vault]"`. |

More detail: [docs/getting-started.md](docs/getting-started.md).

## CLI

```bash
rox forecast T1003.001                     # human-readable forecast
rox forecast "reg save hklm\sam out.hiv"   # classify a command, then forecast
rox forecast T1003.001 --ruleset ./sigma   # match against YOUR Sigma rules
rox forecast T1070.001 --json --out-html report.html --out-navigator layer.json
rox plan actions.txt --ledger ops.jsonl    # forecast a list; record each
rox techniques                             # list covered techniques
rox verify-ledger ops.jsonl                # prove the op log wasn't altered
```

### Bring your own detections

`--ruleset ./path/to/sigma` imports a SigmaHQ rule directory (via the `[sigma]`
extra) and matches rules by their `attack.tXXXX` tags, so the forecast reflects
**your** detection coverage — a real OPSEC answer for a specific SOC, and a
coverage-gap view for the blue team.

### Reproducible operation ledger

Every forecast can be appended to an append-only, **hash-chained** JSONL ledger
(`--ledger`). `rox verify-ledger` recomputes the chain and reports `INTACT` or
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

## Knowledge base (`rox kb`)

Extend coverage from authoritative sources:

```bash
rox kb coverage --ruleset ./sigma         # which pack techniques YOUR Sigma rules cover
rox kb coverage --attack                  # % of all ATT&CK the pack covers (needs [attack])
rox kb scaffold new_pack.json --platform windows   # generate a pack skeleton from ATT&CK
```

`pip install "roxlib[attack]"` enables pulling live MITRE ATT&CK (via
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
pytest --cov=roxlib --cov-report=term-missing   # 57 tests, ~90% coverage
ruff check .      # clean
mypy              # clean
bandit -r roxlib -ll   # clean
```

MIT licensed. See [LICENSE](LICENSE). Not affiliated with MITRE, SpecterOps, or
SigmaHQ; it builds on their open data/specifications.
