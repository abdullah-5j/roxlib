"""Optional at-rest encryption of evidence blobs (roxlib[vault])."""

import pytest

from roxlib.evidence import EvidenceVault
from roxlib.exceptions import EvidenceError

cryptography = pytest.importorskip("cryptography")


def _file(tmp_path, name=b"secret-bytes"):
    p = tmp_path / "secret.bin"
    p.write_bytes(name)
    return str(p)


def test_encrypted_blob_is_not_plaintext_and_verifies(tmp_path):
    root = tmp_path / "vault"
    v = EvidenceVault(root=str(root))
    key = EvidenceVault.new_key()
    ev = v.add(_file(tmp_path), description="d", encrypt=True, key=key)
    assert ev.encrypted and ev.stored_path.endswith(".enc")
    stored = (root / ev.stored_path).read_bytes()
    assert b"secret-bytes" not in stored                 # actually encrypted at rest
    assert v.verify(ev.id, key=key) is True              # plaintext hash matches
    assert v.verify(ev.id, key=EvidenceVault.new_key()) is False  # wrong key


def test_encrypted_export_round_trips(tmp_path):
    v = EvidenceVault(root=str(tmp_path / "vault"))
    key = EvidenceVault.new_key()
    ev = v.add(_file(tmp_path), encrypt=True, key=key)
    out = v.export_file(ev.id, str(tmp_path / "out.bin"), key=key)
    assert open(out, "rb").read() == b"secret-bytes"


def test_encrypt_without_key_is_rejected(tmp_path):
    v = EvidenceVault(root=str(tmp_path / "vault"))
    with pytest.raises(EvidenceError):
        v.add(_file(tmp_path), encrypt=True, key=None)
