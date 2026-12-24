# Security Policy

## Authorized & responsible use

`veroxlib` (Verox Foresight) is **advisory** offensive-security tooling intended
for **authorized** use: penetration-testing engagements with written permission,
CTF competitions, security research on systems you own, and defensive /
purple-team work.

It is advisory by design: it **reports what is loud**, it **executes nothing**,
and it **generates no evasion or bypass payloads**. Use it only in support of
authorized testing. The authors accept no liability for misuse; it is provided
"as is" under the MIT License.

## Security posture

- No execution, no network callbacks to targets, no payload generation.
- The only optional network access is `verox kb` pulling public MITRE ATT&CK data
  from a fixed `raw.githubusercontent.com/mitre/cti` URL (behind the `[attack]`
  extra). The core engine is fully offline.
- Untrusted input (imported Sigma rules, command strings) is parsed, never
  executed; YAML is loaded with `yaml.safe_load`.
- Forecasts are a relative loudness estimate, not a probability or a guarantee.

## Reporting a vulnerability

Report security issues **in veroxlib itself** privately to the maintainer rather
than opening a public issue. Please include a description, impact, reproduction
steps, and any suggested remediation.
