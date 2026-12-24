"""The ``verox`` command-line interface."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import List, Optional

from ._logging import new_run_id, setup_logger
from .foresight import forecast as do_forecast
from .foresight.knowledge import load_knowledge
from .ledger import OperationLedger, forecast_to_html, forecast_to_markdown, navigator_layer

BANNER = (
    "verox: authorized use only. Advisory tool — it reports what is loud, runs nothing, "
    "and generates no evasion payloads. Set VEROX_NO_BANNER=1 to silence."
)


def _banner() -> None:
    import os
    import sys

    if not os.environ.get("VEROX_NO_BANNER"):
        print(f"[!] {BANNER}", file=sys.stderr)


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="verox", description="Verox Foresight — pre-execution detection forecasting")
    sub = p.add_subparsers(dest="cmd")

    f = sub.add_parser("forecast", help="Forecast detectability of a planned action")
    f.add_argument("action", nargs="?", help="Technique id (T1003.001) or a modeled command")
    f.add_argument("--technique", default=None, help="Explicit ATT&CK technique id")
    f.add_argument("--command", default=None, help="Explicit modeled command line")
    f.add_argument("--ruleset", default=None, help="Path to a SigmaHQ rule directory (needs the [sigma] extra)")
    f.add_argument("--platform", default="windows")
    f.add_argument("--json", action="store_true", help="Emit JSON instead of text")
    f.add_argument("--out-md", default=None)
    f.add_argument("--out-html", default=None)
    f.add_argument("--out-navigator", default=None, help="Write an ATT&CK Navigator layer JSON")
    f.add_argument("--ledger", default=None, help="Append this forecast to an operation ledger (JSONL)")

    t = sub.add_parser("techniques", help="List techniques covered by the knowledge pack")
    t.add_argument("--platform", default="windows", help="windows | linux")

    pl = sub.add_parser("plan", help="Forecast a file of actions (one per line)")
    pl.add_argument("file")
    pl.add_argument("--ruleset", default=None)
    pl.add_argument("--ledger", default=None)
    pl.add_argument("--out-navigator", default=None)
    pl.add_argument("--platform", default="windows", help="windows | linux")

    v = sub.add_parser("verify-ledger", help="Verify an operation ledger's hash chain")
    v.add_argument("file")

    kb = sub.add_parser("kb", help="Knowledge-base tooling: ATT&CK/Sigma coverage, scaffold")
    kb.add_argument("kbcmd", choices=["coverage", "scaffold", "attack-stats"])
    kb.add_argument("out", nargs="?", default=None, help="Output path (for scaffold)")
    kb.add_argument("--platform", default="windows", help="windows | linux")
    kb.add_argument("--ruleset", default=None, help="SigmaHQ rule directory, for Sigma coverage")
    kb.add_argument("--attack", action="store_true", help="Compare against live ATT&CK (needs the [attack] extra)")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    _banner()
    args = _build_parser().parse_args(argv)
    new_run_id("verox")
    setup_logger()

    if args.cmd == "forecast":
        return _cmd_forecast(args)
    if args.cmd == "techniques":
        return _cmd_techniques(args)
    if args.cmd == "plan":
        return _cmd_plan(args)
    if args.cmd == "verify-ledger":
        led = OperationLedger(args.file)
        ok = led.verify()
        print(f"ledger: {'INTACT' if ok else 'TAMPERED'} ({len(led.entries())} record(s))")
        return 0 if ok else 1
    if args.cmd == "kb":
        return _cmd_kb(args)

    _build_parser().print_help()
    return 2


def _cmd_forecast(args) -> int:
    fc = do_forecast(
        action=args.action,
        technique=args.technique,
        command=args.command,
        ruleset=args.ruleset,
        platform=args.platform,
    )
    if args.out_md:
        Path(args.out_md).write_text(forecast_to_markdown(fc), encoding="utf-8")
    if args.out_html:
        Path(args.out_html).write_text(forecast_to_html(fc), encoding="utf-8")
    if args.out_navigator:
        Path(args.out_navigator).write_text(json.dumps(navigator_layer([fc]), indent=2), encoding="utf-8")
    if args.ledger:
        OperationLedger(args.ledger).record(fc)

    if args.json:
        print(json.dumps(fc.to_dict(), indent=2, default=str))
    else:
        print(forecast_to_markdown(fc))
    return 0


def _cmd_techniques(args) -> int:
    k = load_knowledge(platform=args.platform)
    print(f"# Verox knowledge pack v{k.version} ({args.platform}) - {len(k.all_technique_ids())} techniques\n")
    for tid in k.all_technique_ids():
        t = k.technique_ref(tid)
        print(f"{tid:12} {t.tactic:18} {t.name}")
    return 0


def _cmd_plan(args) -> int:
    actions = [ln.strip() for ln in Path(args.file).read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.strip().startswith("#")]
    led = OperationLedger(args.ledger) if args.ledger else None
    forecasts = []
    for action in actions:
        fc = do_forecast(action=action, ruleset=args.ruleset, platform=args.platform)
        forecasts.append(fc)
        if led is not None:
            led.record(fc)
        print(f"{fc.level.upper():8} {fc.score:3}/100  {action}")
    if args.out_navigator:
        Path(args.out_navigator).write_text(json.dumps(navigator_layer(forecasts), indent=2), encoding="utf-8")
    return 0


def _cmd_kb(args) -> int:
    from . import kb
    from .exceptions import DependencyError

    k = load_knowledge(platform=args.platform)

    if args.kbcmd == "attack-stats":
        try:
            techs = kb.fetch_attack_techniques(platform=args.platform)
        except DependencyError as e:
            print(f"[-] {e}")
            return 2
        cov = kb.attack_coverage(k, techs)
        print(f"ATT&CK ({args.platform}): {cov['attack_total']} techniques; pack covers "
              f"{cov['covered']} ({cov['coverage_pct']}%)")
        return 0

    if args.kbcmd == "scaffold":
        if not args.out:
            print("[-] scaffold needs an output path: verox kb scaffold out.json")
            return 2
        try:
            n = kb.write_scaffold(args.out, platform=args.platform)
        except DependencyError as e:
            print(f"[-] {e}")
            return 2
        print(f"[+] Wrote scaffold for {n} ATT&CK technique(s) -> {args.out}")
        return 0

    # coverage
    did = False
    if args.ruleset:
        sc = kb.sigma_coverage(k, args.ruleset)
        print(f"Sigma coverage ({sc['ruleset']}, {sc['ruleset_rules']} rules): "
              f"{sc['techniques_with_rules']}/{sc['pack_techniques']} pack techniques have >=1 rule")
        if sc["techniques_without_rules"]:
            print("  uncovered: " + ", ".join(sc["techniques_without_rules"][:20]))
        did = True
    if args.attack:
        try:
            techs = kb.fetch_attack_techniques(platform=args.platform)
            cov = kb.attack_coverage(k, techs)
            print(f"ATT&CK coverage ({args.platform}): {cov['covered']}/{cov['attack_total']} "
                  f"({cov['coverage_pct']}%)")
        except DependencyError as e:
            print(f"[-] {e}")
        did = True
    if not did:
        print(f"Pack ({args.platform}) v{k.version}: {len(k.all_technique_ids())} techniques, "
              f"{len(k.seed_rules())} seed rules. Pass --ruleset DIR or --attack for coverage.")
    return 0


__all__ = ["main"]
