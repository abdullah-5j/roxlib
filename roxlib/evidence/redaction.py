"""Best-effort redaction of secrets and personal data from text.

This is a safety net for descriptions, notes and text evidence placed into
deliverables — not a guarantee. It never inspects the filesystem or network and
only transforms the string it is given. Patterns are conservative (favouring
false negatives over corrupting legitimate content); review redacted output.
"""

from __future__ import annotations

import re
from typing import List, Tuple

# (kind, compiled pattern). Order matters: more specific first.
_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private-key-block", re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----",
        re.DOTALL)),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b")),
    ("bearer-token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{12,}")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("password-assignment", re.compile(
        r"(?i)\b(pass(?:word|wd)?|secret|api[_-]?key|token)\b\s*[:=]\s*(?P<v>\S+)")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
    ("ipv4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
    ("credit-card", re.compile(r"\b(?:\d[ -]?){13,16}\b")),
]

_PLACEHOLDER = "[REDACTED:{kind}]"


def redact_text(text: str, *, kinds: List[str] | None = None) -> str:
    """Return ``text`` with recognised secrets/PII replaced by placeholders.

    ``kinds`` optionally restricts which categories are redacted (default: all).
    """
    if not text:
        return text
    out = text
    for kind, pat in _PATTERNS:
        if kinds is not None and kind not in kinds:
            continue
        if kind == "password-assignment":
            out = pat.sub(lambda m: m.group(0).replace(m.group("v"), _PLACEHOLDER.format(kind="secret")), out)
        else:
            out = pat.sub(_PLACEHOLDER.format(kind=kind), out)
    return out


def redact_bytes(data: bytes, *, encoding: str = "utf-8") -> bytes:
    """Redact text-like bytes; binary (undecodable) content is returned unchanged."""
    try:
        text = data.decode(encoding)
    except (UnicodeDecodeError, ValueError):
        return data
    return redact_text(text).encode(encoding)
