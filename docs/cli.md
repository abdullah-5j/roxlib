# CLI reference

The `rox` command mirrors the library. `rox --version` prints the version; most
commands take an engagement working directory. Set `ROX_NO_BANNER=1` to silence
the authorized-use banner (printed to stderr).

Exit codes: `0` success, `1` a verification failure (e.g. a tampered ledger), `2`
a usage or typed error (the message is printed with a `[-]` prefix).

## Foresight / knowledge

```bash
rox forecast T1003.001 [--json] [--ruleset DIR] [--platform windows|linux]
rox forecast --command "reg save hklm\\sam out" [--out-md F] [--out-html F] [--out-navigator F] [--ledger F]
rox techniques [--platform windows|linux]
rox plan actions.txt [--ruleset DIR] [--ledger F] [--out-navigator F]
rox verify-ledger operations.jsonl
rox kb coverage [--ruleset DIR] [--attack]
rox kb attack-stats [--platform ...]        # needs the [attack] extra
rox kb scaffold out.json [--platform ...]
```

## Engagement

```bash
rox engagement new WD --name N [--client C] [--operator O] [--scope A ...] [--exclude X ...] [--expires ISO] [--authorization REF]
rox engagement show WD
rox engagement verify WD
rox engagement stop WD --reason "..."
rox engagement resume WD
rox engagement close WD [--force --reason "..."]
```

## Evidence

```bash
rox evidence add WD FILE [--description D] [--classification public|internal|confidential|secret] [--tag T ...] [--note N]
rox evidence list WD [--json]
rox evidence show WD ID
rox evidence verify WD [ID]
```

## Cleanup

```bash
rox cleanup register WD --description D [--change-type TYPE] [--target T] [--optional] [--verify-required]
rox cleanup list WD [--json]
rox cleanup restore WD ID [--by WHO]
rox cleanup verify WD ID [--by WHO]
rox cleanup waive WD ID --reason "..."
rox cleanup assign WD ID --to OPERATOR
rox cleanup summary WD [--json]
```

## Findings

```bash
rox finding add WD --title T [--severity info|low|medium|high|critical] [--affected A] [--description D] [--recommendation R] [--cvss N] [--cwe C] [--tag T ...] [--no-dedup]
rox finding list WD [--severity S] [--status S] [--json]
rox finding show WD ID
rox finding status WD ID --status confirmed|remediated|accepted_risk|false_positive
rox finding retest WD ID --outcome remediated|still_vulnerable|not_tested [--by WHO] [--note N]
rox finding link WD ID --evidence EVIDENCE_ID
rox finding assign WD ID --to OPERATOR
```

## Reporting & handover

```bash
rox report WD [--format markdown|html|json] [--audience executive|technical] [--redact] [--out FILE]
rox handover WD [--redact] [--json]
```

Ids (evidence, cleanup, findings) can be given as a unique prefix — the short id
the `list` commands print.
