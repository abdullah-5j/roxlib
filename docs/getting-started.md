# Getting started

## Install

roxlib needs **Python 3.9+** (Linux, Windows, macOS). The core engine has **zero
runtime dependencies**. Install it inside a virtual environment, or via pipx if you
only want the CLI.

```bash
pip install roxlib                 # core, zero runtime dependencies
pip install "roxlib[sigma]"        # + SigmaHQ ruleset matching (pyyaml)
pip install "roxlib[vault]"        # + at-rest evidence encryption (cryptography)
pip install "roxlib[attack]"       # + live MITRE ATT&CK pull
```

### Recommended: a virtual environment

**Linux / macOS**
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install roxlib
```

**Windows (PowerShell)**
```powershell
py -m venv .venv; .venv\Scripts\Activate.ps1
pip install roxlib
```

### Kali / Debian / Ubuntu (PEP 668)

Modern Debian-family systems mark the system Python as *externally managed*, so a
bare `pip install roxlib` fails with `error: externally-managed-environment`. **Do
not** use `sudo pip` or `--break-system-packages` — they can corrupt system
packages. Use one of:

- **A virtual environment** (above). You may first need `sudo apt install
  python3-venv` for the venv module itself.
- **pipx**, for a CLI-only install that stays isolated but lands `rox` on your
  `PATH`:
  ```bash
  sudo apt install pipx    # or: python3 -m pip install --user pipx
  pipx ensurepath
  pipx install roxlib      # add extras: pipx install "roxlib[sigma]"
  ```

**pipx vs. venv:** pipx is for *using the `rox` command* (it manages a hidden env
per app); a venv is for *developing against `import roxlib`* in your own project.

### Verify, upgrade, uninstall

```bash
rox --version                               # -> roxlib 0.7.9
python -c "import roxlib; print(roxlib.__version__)"
pip install --upgrade roxlib                # venv;  pipx upgrade roxlib
pip uninstall roxlib                        # venv;  pipx uninstall roxlib
```

### Troubleshooting

- `externally-managed-environment` → use a venv or pipx (never `sudo pip`).
- `rox: command not found` → `pipx ensurepath` then reopen the shell, or activate
  your venv.
- `No module named roxlib` → you're in a different interpreter than the install;
  activate the venv or use `python -m roxlib`.
- `python3 -m venv` fails on Debian/Kali → `sudo apt install python3-venv`.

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
