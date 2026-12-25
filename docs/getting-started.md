# Getting started

## Install

roxlib needs **Python 3.9+** (Linux, Windows, macOS). The core engine has **zero
runtime dependencies**. Install it inside a **virtual environment** (recommended
for any use), or via **pipx** if you only want the CLI. A venv isn't strictly
required — roxlib installs into any environment you control — but it's the safest
default; avoid installing into the system Python.

### Recommended: a virtual environment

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

Extras (install inside the activated venv):
```bash
python -m pip install "roxlib[sigma]"    # SigmaHQ ruleset matching (pyyaml)
python -m pip install "roxlib[vault]"    # at-rest evidence encryption (cryptography)
python -m pip install "roxlib[attack]"   # live MITRE ATT&CK pull
```

### Kali / Debian / Ubuntu (PEP 668)

Debian-family systems mark the system Python as *externally managed*, so a bare
`pip install roxlib` fails with `error: externally-managed-environment`. **Do not**
use `sudo pip`, `pip --user`, or `--break-system-packages` — they can corrupt
system packages. Install the OS package for your chosen method first:

```bash
sudo apt install python3-venv python3-pip   # for a virtual environment
sudo apt install pipx                        # for pipx
```

Then use the venv steps above, or pipx below.

### pipx (CLI only)

[pipx](https://pipx.pypa.io) installs the `rox` CLI into its own isolated
environment, **per-user by default**, and puts it on your `PATH` without touching
system packages.

```bash
pipx ensurepath
pipx install roxlib          # add extras: pipx install "roxlib[sigma]"
```

**pipx vs. venv:** pipx is for *using the `rox` command* — its environment is not
on your import path, so you can't `import roxlib` from it. A venv is for
*developing against `import roxlib`* in your own project.

### Verify

In a **venv** (same interpreter for CLI and imports):
```bash
rox --version
python -m pip show roxlib
python -c "import roxlib; print(roxlib.__version__)"
```

With **pipx** (CLI only — there is no importable package on your path):
```bash
rox --version
```

### Upgrade / uninstall

```bash
python -m pip install --upgrade roxlib   # venv
python -m pip uninstall roxlib           # venv
pipx upgrade roxlib                        # pipx
pipx uninstall roxlib
```

### Troubleshooting

- `externally-managed-environment` → use a venv or pipx (never `sudo pip`,
  `pip --user`, or `--break-system-packages`).
- `rox: command not found` → `pipx ensurepath` then reopen the shell, or activate
  your venv.
- `No module named roxlib` → you're using a different interpreter than the install;
  activate the venv and use its `python` (pipx installs the CLI only, not an
  importable package).
- `python3 -m venv` fails on Debian/Kali → `sudo apt install python3-venv python3-pip`.

## A five-minute tour

```python
from roxlib import Engagement

# 1. Authorize — assets, exclusions, expiry; disk is the source of truth.
eng = Engagement.create(
    "Project Phoenix", client="Example Corp", operator="abdullah",
    scope=["*.example.com", "10.0.0.0/8"],
    exclusions=["vpn.example.com"],
    expires="2026-12-31",
    workdir="./phoenix",
)

# 2. Check scope before you act (raises ScopeError if out of scope / stopped / expired).
eng.authorize("api.example.com")

# 3. OPSEC pre-flight: how loud is a planned action? (also recorded to the ledger)
fc = eng.forecast("T1003.001")
print(fc.level, fc.score)

# 4. Capture evidence, record a finding, and link them.
ev = eng.add_evidence("screenshot.png", description="admin panel",
                      classification="confidential")
f = eng.add_finding("Excessive privileges", severity="high", affected="dc01")
eng.link_evidence(f.id, ev.id)

# 5. Track a temporary change so the engagement can't be closed until it's reversed.
item = eng.register_cleanup("added svc-test account", change_type="account")
eng.cleanup.restore(item.id, by="abdullah")

# 6. Produce a deliverable and verify the record is intact.
eng.export_report("phoenix-technical.html", audience="technical")
print(eng.verify())            # operation-ledger hash chain intact
```

## What gets written

Everything lives under `workdir/`, and nothing leaves the machine:

```
phoenix/
  engagement.json      # manifest (authorization, metadata), atomically written
  operations.jsonl     # hash-chained, tamper-evident operation ledger
  evidence/            # evidence index + stored blobs
  findings.jsonl       # findings
  cleanup.jsonl        # cleanup items
```

Next: [the engagement lifecycle](engagement.md).
