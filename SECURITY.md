# Security Policy

## Authorized & responsible use

`roxlib` (Roxlib Foresight) is **advisory** offensive-security tooling intended
for **authorized** use: penetration-testing engagements with written permission,
CTF competitions, security research on systems you own, and defensive /
purple-team work.

It is advisory by design: it **reports what is loud**, it **executes nothing**,
and it **generates no evasion or bypass payloads**. Use it only in support of
authorized testing. The authors accept no liability for misuse; it is provided
"as is" under the MIT License.

## Security posture

- No execution, no network callbacks to targets, no payload generation.
- The only optional network access is `rox kb` pulling public MITRE ATT&CK data
  from a fixed `raw.githubusercontent.com/mitre/cti` URL (behind the `[attack]`
  extra). The core engine is fully offline.
- Untrusted input (imported Sigma rules, command strings) is parsed, never
  executed; YAML is loaded with `yaml.safe_load`.
- Forecasts are a relative loudness estimate, not a probability or a guarantee.

## Supported versions

roxlib is pre-1.0 and ships from a single active line. Only the **latest released
version** receives security fixes; a fix is published as a new patch release rather
than backported to older versions.

| Version | Supported |
| --- | --- |
| Latest `0.7.x` release | ✅ |
| Any older version | ❌ — upgrade to the latest |

This reflects current practice for a pre-1.0 project and is **not** a long-term
support commitment; the policy may change as the project matures toward 1.0.

## Reporting a vulnerability

Report security issues **in roxlib itself** privately — **do not open a public
issue**, and never include real credentials, client data, or confidential
engagement details in a report.

GitHub **private vulnerability reporting** is enabled for this repository. Use the
repository's **Security → "Report a vulnerability"** form to open a private advisory
visible only to you and the maintainers. If you cannot reach that form, contact the
maintainer privately through a verified channel before disclosing anything publicly.

Please include a description, impact, reproduction steps, and any suggested
remediation.
