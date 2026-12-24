"""Redaction of secrets/PII from text (best-effort safety net)."""

from roxlib.evidence import redact_text
from roxlib.evidence.redaction import redact_bytes


def test_redacts_common_secrets():
    text = (
        "email bob@example.com\n"
        "aws AKIAIOSFODNN7EXAMPLE\n"
        "password = hunter2\n"
        "token: eyJhbGci.OiJIUzI1NiIsIn.R5cCI6IkpXVCJ9\n"
    )
    out = redact_text(text)
    assert "bob@example.com" not in out
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert "hunter2" not in out
    assert "eyJhbGci" not in out
    assert out.count("[REDACTED") >= 4


def test_private_key_block_redacted():
    text = "-----BEGIN RSA PRIVATE KEY-----\nMIIabc123\n-----END RSA PRIVATE KEY-----"
    assert "MIIabc123" not in redact_text(text)


def test_kinds_filter():
    text = "bob@example.com and AKIAIOSFODNN7EXAMPLE"
    out = redact_text(text, kinds=["email"])
    assert "bob@example.com" not in out
    assert "AKIAIOSFODNN7EXAMPLE" in out          # not requested -> left alone


def test_empty_and_clean_text_unchanged():
    assert redact_text("") == ""
    assert redact_text("nothing sensitive here") == "nothing sensitive here"


def test_binary_bytes_returned_unchanged():
    blob = bytes(range(256))                        # not valid utf-8
    assert redact_bytes(blob) == blob
