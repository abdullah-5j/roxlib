"""The ``rox`` command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from ._logging import new_run_id, setup_logger
from .exceptions import LedgerDurabilityError, LedgerError
from .foresight import forecast as do_forecast
from .foresight.knowledge import load_knowledge
from .ledger import OperationLedger, forecast_to_html, forecast_to_markdown, navigator_layer

BANNER = (
    "rox: authorized use only. Advisory tool — it reports what is loud, runs nothing, "
    "and generates no evasion payloads. Set ROX_NO_BANNER=1 to silence."
)


def _banner() -> None:
    import os
    import sys

    if not os.environ.get("ROX_NO_BANNER"):
        print(f"[!] {BANNER}", file=sys.stderr)


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="rox", description="roxlib — offline SDK for authorized red-team engagements")
    from . import __version__
    p.add_argument("--version", action="version", version=f"roxlib {__version__}")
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

    eng = sub.add_parser("engagement", help="Manage an authorized engagement")
    eng.add_argument("engcmd", choices=["new", "show", "stop", "resume", "verify", "close"])
    eng.add_argument("workdir", help="Engagement working directory")
    eng.add_argument("--name", default=None)
    eng.add_argument("--client", default="")
    eng.add_argument("--operator", default="")
    eng.add_argument("--scope", action="append", default=None, help="In-scope asset (repeatable)")
    eng.add_argument("--exclude", action="append", default=None, help="Explicit exclusion (repeatable)")
    eng.add_argument("--expires", default=None, help="ISO date/datetime the authorization expires")
    eng.add_argument("--authorization", default=None, help="Reference to the authorization document")
    eng.add_argument("--reason", default="", help="Reason (for stop / forced close)")
    eng.add_argument("--force", action="store_true", help="Close despite outstanding cleanup (needs --reason)")
    eng.add_argument("--permissive", action="store_true",
                     help="Create a non-strict (permissive) engagement; default is strict/deny-by-default")

    cl = sub.add_parser("cleanup", help="Track authorized temporary changes and gate closure")
    cl.add_argument("clcmd", choices=["register", "list", "restore", "verify", "waive", "assign", "summary"])
    cl.add_argument("workdir", help="Engagement working directory")
    cl.add_argument("item", nargs="?", help="Cleanup item id (restore/verify/waive)")
    cl.add_argument("--description", default="")
    cl.add_argument("--change-type", dest="change_type", default="other",
                    help="account | file | config | service | artifact | registry | other")
    cl.add_argument("--target", default="")
    cl.add_argument("--owner", default="")
    cl.add_argument("--optional", action="store_true", help="Not mandatory for closure")
    cl.add_argument("--verify-required", dest="verify_required", action="store_true")
    cl.add_argument("--by", default="")
    cl.add_argument("--to", dest="to", default="", help="Operator to assign to (for assign)")
    cl.add_argument("--reason", default="", help="Reason (for waive)")
    cl.add_argument("--note", default=None)
    cl.add_argument("--json", action="store_true")

    ev = sub.add_parser("evidence", help="Manage the engagement's evidence vault")
    ev.add_argument("evcmd", choices=["add", "list", "show", "verify"])
    ev.add_argument("workdir", help="Engagement working directory")
    ev.add_argument("file", nargs="?", help="File to add, or an evidence id (show/verify)")
    ev.add_argument("--description", default="")
    ev.add_argument("--classification", default="confidential",
                    help="public | internal | confidential | secret")
    ev.add_argument("--tag", action="append", default=None, help="Tag (repeatable)")
    ev.add_argument("--note", default=None)
    ev.add_argument("--operator", default=None)
    ev.add_argument("--json", action="store_true")

    fd = sub.add_parser("finding", help="Manage engagement findings")
    fd.add_argument("fdcmd", choices=["add", "list", "show", "status", "retest", "link", "assign"])
    fd.add_argument("workdir", help="Engagement working directory")
    fd.add_argument("item", nargs="?", help="Finding id (show/status/retest/link)")
    fd.add_argument("--title", default="")
    fd.add_argument("--severity", default=None, help="info | low | medium | high | critical (default medium on add)")
    fd.add_argument("--affected", default="")
    fd.add_argument("--description", default="")
    fd.add_argument("--recommendation", default="")
    fd.add_argument("--cvss", type=float, default=None)
    fd.add_argument("--cwe", default=None)
    fd.add_argument("--tag", action="append", default=None, help="Tag (repeatable)")
    fd.add_argument("--status", default=None, help="Set status (for 'status')")
    fd.add_argument("--outcome", default=None, help="remediated | still_vulnerable | not_tested (for 'retest')")
    fd.add_argument("--evidence", default=None, help="Evidence id (for 'link')")
    fd.add_argument("--to", dest="to", default="", help="Operator to assign to (for 'assign')")
    fd.add_argument("--by", default="")
    fd.add_argument("--note", default=None)
    fd.add_argument("--no-dedup", dest="no_dedup", action="store_true", help="Do not merge duplicates")
    fd.add_argument("--json", action="store_true")

    rp = sub.add_parser("report", help="Render an engagement report (executive/technical)")
    rp.add_argument("workdir", help="Engagement working directory")
    rp.add_argument("--format", dest="format", default="markdown", help="markdown | html | json")
    rp.add_argument("--audience", default="technical", help="executive | technical")
    rp.add_argument("--redact", action="store_true", help="Redact secrets/PII from free text")
    rp.add_argument("--out", default=None, help="Write to this file (format inferred from extension)")

    ho = sub.add_parser("handover", help="Print a handover summary for the next operator")
    ho.add_argument("workdir", help="Engagement working directory")
    ho.add_argument("--redact", action="store_true", help="Redact secrets/PII from free text")
    ho.add_argument("--json", action="store_true")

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
    new_run_id("rox")
    setup_logger()
    try:
        return _dispatch(args)
    except LedgerDurabilityError:
        # The operation's own state was already persisted (the manifest/store is
        # written before the ledger logs it); only the final ledger sync was not
        # confirmed. Report a nonzero result with concise, safe guidance — no raw
        # notes/record contents, no traceback, and no false rollback claim. The
        # typed exception is preserved for the Python API; only the CLI boundary
        # converts it to an exit code. (Checked before the generic LedgerError
        # below because it is a subclass.)
        print(
            "[!] ledger durability unconfirmed: the operation was written and "
            "flushed, but its final sync could not be confirmed. Any state change "
            "may already be persisted. Reopen the engagement and reconcile "
            "(run 'rox engagement verify') before retrying; do not re-run blindly.",
            file=sys.stderr,
        )
        return 3
    except LedgerError:
        # The operation ledger could not record the event (e.g. a pre-existing
        # torn or unreadable chain). Do NOT claim the action itself was refused or
        # rolled back: some commands (e.g. emergency stop) persist their state
        # change before logging, so it may already be saved, while others (e.g.
        # close) guard on this first and change nothing. Report the ledger failure
        # safely and tell the operator to check the saved engagement and the
        # ledger. No record contents, no raw exception chain, no success text.
        print(
            "[-] ledger error: the operation could not be recorded in the ledger. "
            "A state change may already have been saved — check the engagement and "
            "verify the ledger (run 'rox engagement verify') before retrying.",
            file=sys.stderr,
        )
        return 4


def _dispatch(args) -> int:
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
    if args.cmd == "engagement":
        return _cmd_engagement(args)
    if args.cmd == "evidence":
        return _cmd_evidence(args)
    if args.cmd == "cleanup":
        return _cmd_cleanup(args)
    if args.cmd == "finding":
        return _cmd_finding(args)
    if args.cmd == "report":
        return _cmd_report(args)
    if args.cmd == "handover":
        return _cmd_handover(args)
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
    print(f"# Roxlib knowledge pack v{k.version} ({args.platform}) - {len(k.all_technique_ids())} techniques\n")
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
        status = "UNKNOWN    n/a" if fc.unknown else f"{fc.level.upper():8} {fc.score:3}/100"
        print(f"{status}  {action}")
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
            print("[-] scaffold needs an output path: rox kb scaffold out.json")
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


def _cmd_engagement(args) -> int:
    from .engagement import Engagement
    from .exceptions import AuthorizationError, EngagementError

    if args.engcmd == "new":
        try:
            eng = Engagement.create(
                name=args.name or "engagement", client=args.client, operator=args.operator,
                scope=args.scope, exclusions=args.exclude, expires=args.expires,
                authorization=args.authorization, workdir=args.workdir,
                strict=not args.permissive,  # deny-by-default, matching the Python API
            )
        except (AuthorizationError, EngagementError) as e:
            print(f"[-] {e}")
            return 2
        print(f"[+] Engagement '{eng.name}' created at {eng.workdir} (id {eng.engagement_id[:12]})")
        return 0

    try:
        eng = Engagement.load(args.workdir)
    except EngagementError as e:
        print(f"[-] {e}")
        return 2

    if args.engcmd == "show":
        print(json.dumps(eng.summary(), indent=2, default=str))
    elif args.engcmd == "stop":
        eng.emergency_stop(reason=args.reason)
        print("[!] Emergency stop ENGAGED - all scope checks now fail until resumed.")
    elif args.engcmd == "resume":
        eng.resume()
        print("[+] Engagement resumed.")
    elif args.engcmd == "verify":
        # A brand-new engagement has no operations yet (MISSING/EMPTY) — that is
        # not tampering. Only genuine corruption of recorded operations fails.
        v = eng.verify_detailed()
        state = v.state.value
        label = {
            "VERIFIED": "INTACT",
            "EMPTY": "no operations recorded yet",
            "MISSING": "no operations recorded yet",
        }.get(state, f"PROBLEM ({state})")
        print(f"operations ledger: {label} ({v.records} record(s))")
        return 0 if state in ("VERIFIED", "EMPTY", "MISSING") else 1
    elif args.engcmd == "close":
        try:
            eng.close(force=args.force, reason=args.reason or None)
        except EngagementError as exc:
            print(f"[-] {exc}")
            print(eng.cleanup.format_summary())
            return 2
        print(f"[+] Engagement closed at {eng.closed_at}.")
    return 0


def _cmd_evidence(args) -> int:
    from .engagement import Engagement
    from .exceptions import EngagementError, EvidenceError

    try:
        eng = Engagement.load(args.workdir)
    except EngagementError as exc:
        print(f"[-] {exc}")
        return 2
    vault = eng.evidence

    try:
        if args.evcmd == "add":
            if not args.file:
                print("[-] evidence add needs a file path")
                return 2
            ev = eng.add_evidence(
                args.file, description=args.description, classification=args.classification,
                tags=args.tag, note=args.note, operator=args.operator,
            )
            dup = f" [duplicate of {ev.duplicate_of[:12]}]" if ev.duplicate_of else ""
            print(f"[+] Added {ev.id[:12]} {ev.classification} {ev.original_filename} "
                  f"({ev.size} bytes, sha256 {ev.sha256[:12]}){dup}")
            return 0

        if args.evcmd == "list":
            items = vault.list()
            if args.json:
                print(json.dumps([e.to_dict() for e in items], indent=2))
                return 0
            if not items:
                print("(no evidence)")
                return 0
            for e in items:
                dup = " dup" if e.duplicate_of else ""
                print(f"{e.id[:12]} {e.classification:12} {e.original_filename}{dup}  {e.description}")
            return 0

        if args.evcmd == "show":
            if not args.file:
                print("[-] evidence show needs an evidence id")
                return 2
            print(json.dumps(vault.get(args.file).to_dict(), indent=2))
            return 0

        # verify
        if args.file:
            ok = vault.verify(args.file)
            print(f"{args.file[:12]}: {'VERIFIED' if ok else 'FAILED'}")
            return 0 if ok else 1
        results = vault.verify_all()
        if not results:
            print("(no evidence)")
            return 0
        for eid, ok in results.items():
            print(f"{eid[:12]}: {'VERIFIED' if ok else 'FAILED'}")
        return 0 if all(results.values()) else 1
    except EvidenceError as exc:
        print(f"[-] {exc}")
        return 2


def _cmd_cleanup(args) -> int:
    from .engagement import Engagement
    from .exceptions import CleanupError, EngagementError

    try:
        eng = Engagement.load(args.workdir)
    except EngagementError as exc:
        print(f"[-] {exc}")
        return 2
    tr = eng.cleanup

    try:
        if args.clcmd == "summary":
            print(json.dumps(tr.summary(), indent=2) if args.json else tr.format_summary())
            return 0

        if args.clcmd == "register":
            if not args.description:
                print("[-] cleanup register needs --description")
                return 2
            kw = dict(
                change_type=args.change_type, target=args.target,
                mandatory=not args.optional, verify_required=args.verify_required, note=args.note,
            )
            if args.owner:
                kw["owner"] = args.owner
            it = eng.register_cleanup(args.description, **kw)
            tail = "" if it.mandatory else " (optional)"
            print(f"[+] Registered {it.id[:12]} {it.change_type} '{it.description}'{tail}")
            return 0

        if args.clcmd == "list":
            items = tr.list()
            if args.json:
                print(json.dumps([i.to_dict() for i in items], indent=2))
                return 0
            if not items:
                print("(no cleanup items)")
                return 0
            for i in items:
                mark = "" if i.mandatory else " [optional]"
                need = " [needs verify]" if i.requires_verification() else ""
                asg = f" @{i.assignee}" if i.assignee else ""
                print(f"{i.id[:12]} {i.status:9} {i.change_type:8} {i.description}{mark}{need}{asg}")
            return 0

        # transitions
        if not args.item:
            print(f"[-] cleanup {args.clcmd} needs an item id")
            return 2
        if args.clcmd == "restore":
            it = tr.restore(args.item, by=args.by, note=args.note)
        elif args.clcmd == "verify":
            it = tr.verify(args.item, by=args.by)
        elif args.clcmd == "assign":
            it = tr.assign(args.item, args.to, by=args.by)
            print(f"[+] {it.id[:12]} assigned to {args.to or '(unassigned)'}")
            return 0
        else:  # waive
            if not args.reason:
                print("[-] cleanup waive needs --reason")
                return 2
            it = tr.waive(args.item, reason=args.reason, by=args.by)
        print(f"[+] {it.id[:12]} -> {it.status}")
        return 0
    except CleanupError as exc:
        print(f"[-] {exc}")
        return 2


def _cmd_finding(args) -> int:
    from .engagement import Engagement
    from .exceptions import EngagementError, EvidenceError, FindingError

    try:
        eng = Engagement.load(args.workdir)
    except EngagementError as exc:
        print(f"[-] {exc}")
        return 2
    store = eng.findings

    try:
        if args.fdcmd == "add":
            if not args.title:
                print("[-] finding add needs --title")
                return 2
            f = eng.add_finding(
                args.title, severity=args.severity or "medium", affected=args.affected,
                description=args.description, recommendation=args.recommendation,
                cvss=args.cvss, cwe=args.cwe, tags=args.tag, note=args.note,
                dedup=not args.no_dedup,
            )
            merged = " (merged duplicate)" if f.occurrences > 1 else ""
            print(f"[+] {f.id[:12]} {f.severity:8} {f.status:10} {f.title}{merged}")
            return 0

        if args.fdcmd == "list":
            items = store.list(severity=args.severity, status=args.status)
            if args.json:
                print(json.dumps([f.to_dict() for f in items], indent=2))
                return 0
            if not items:
                print("(no findings)")
                return 0
            for f in items:
                ev = f" ev:{len(f.evidence_ids)}" if f.evidence_ids else ""
                occ = f" x{f.occurrences}" if f.occurrences > 1 else ""
                asg = f" @{f.assignee}" if f.assignee else ""
                print(f"{f.id[:12]} {f.severity:8} {f.status:14} {f.title}{occ}{ev}{asg}")
            return 0

        if args.fdcmd == "show":
            if not args.item:
                print("[-] finding show needs a finding id")
                return 2
            print(json.dumps(store.get(args.item).to_dict(), indent=2))
            return 0

        # transitions need an id
        if not args.item:
            print(f"[-] finding {args.fdcmd} needs a finding id")
            return 2
        if args.fdcmd == "status":
            if not args.status:
                print("[-] finding status needs --status")
                return 2
            f = store.set_status(args.item, args.status, by=args.by)
        elif args.fdcmd == "assign":
            f = store.assign(args.item, args.to, by=args.by)
            print(f"[+] {f.id[:12]} assigned to {args.to or '(unassigned)'}")
            return 0
        elif args.fdcmd == "retest":
            if not args.outcome:
                print("[-] finding retest needs --outcome")
                return 2
            f = store.retest(args.item, args.outcome, by=args.by, note=args.note)
        else:  # link
            if not args.evidence:
                print("[-] finding link needs --evidence <id>")
                return 2
            try:
                f = eng.link_evidence(args.item, args.evidence)
            except EvidenceError as exc:
                print(f"[-] {exc}")
                return 2
        print(f"[+] {f.id[:12]} {f.status:14} {f.title}")
        return 0
    except FindingError as exc:
        print(f"[-] {exc}")
        return 2


def _cmd_handover(args) -> int:
    import json as _json

    from .engagement import Engagement
    from .exceptions import EngagementError

    try:
        eng = Engagement.load(args.workdir)
    except EngagementError as exc:
        print(f"[-] {exc}")
        return 2
    if args.json:
        print(_json.dumps(eng.handover_data(redact=args.redact), indent=2, default=str))
    else:
        print(eng.handover(redact=args.redact))
    return 0


def _cmd_report(args) -> int:
    from .engagement import Engagement
    from .exceptions import EngagementError

    try:
        eng = Engagement.load(args.workdir)
    except EngagementError as exc:
        print(f"[-] {exc}")
        return 2
    try:
        if args.out:
            path = eng.export_report(args.out, fmt=None, audience=args.audience, redact=args.redact)
            print(f"[+] Wrote {args.audience} report -> {path}")
        else:
            print(eng.report(fmt=args.format, audience=args.audience, redact=args.redact))
    except ValueError as exc:
        print(f"[-] {exc}")
        return 2
    return 0


__all__ = ["main"]
