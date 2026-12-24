"""Independent Roxlib release checks for 0.7.1 and later.

Run with pytest in an environment containing roxlib[dev]. Uses temporary
directories and synthetic data only. These are proposed acceptance criteria.
A passing control confirms an existing behavior. The other tests intentionally
fail where the reviewed wheel did not meet the criteria. A typed refusal or
conflict is acceptable where silently accepting the change would lose data.
"""

from datetime import datetime, timezone
from pathlib import Path

import pytest

from roxlib import Authorization, Engagement, OperationLedger, cli
from roxlib.evidence import EvidenceVault
from roxlib.exceptions import AuthorizationError, EngagementError, RoxError

ASSET = "fixture.invalid"
WINDOW = "Mon-Fri 18:00-06:00"


@pytest.fixture
def eng(tmp_path):
    return Engagement.create(
        "Demo", operator="Operator A", scope=[ASSET], workdir=str(tmp_path / "demo")
    )


def test_control_normal_stop_propagates(eng):
    other = Engagement.load(eng.workdir)
    assert other.allows(ASSET)
    eng.emergency_stop(reason="review")
    assert not other.allows(ASSET)


def test_control_new_windows_roundtrip():
    original = Authorization.create(assets=[ASSET], windows=[WINDOW], strict=True)
    reopened = Authorization.from_dict(original.to_dict())
    assert len(reopened.windows) == 1
    assert not reopened.allows(ASSET, at=datetime(2026, 12, 30, 12, tzinfo=timezone.utc))


def test_control_normal_cleanup_blocks_closure(eng):
    eng.register_cleanup("Pending task")
    with pytest.raises(EngagementError):
        eng.close()


def test_control_missing_ledger(eng):
    assert eng.verify_detailed().state.value == "MISSING"
    assert not eng.verify()


def test_legacy_window_preserved_or_rejected():
    # The previous serializer emitted a weekday list and times including seconds.
    old = {
        "assets": [ASSET],
        "strict": True,
        "windows": ["[0, 1, 2, 3, 4] 18:00:00-06:00:00"],
    }
    try:
        loaded = Authorization.from_dict(old)
    except AuthorizationError:
        return
    assert len(loaded.windows) == 1
    assert not loaded.allows(ASSET, at=datetime(2026, 12, 30, 12, tzinfo=timezone.utc))


def test_monday_before_first_approved_evening():
    policy = Authorization.create(assets=[ASSET], windows=[WINDOW], strict=True)
    assert not policy.allows(ASSET, at=datetime(2026, 12, 28, 3, tzinfo=timezone.utc))


@pytest.mark.parametrize("state", ["missing", "truncated", "empty_object"])
def test_unusable_manifest_denies_existing_session(eng, state):
    manifest = Path(eng.workdir) / "engagement.json"
    assert eng.allows(ASSET)
    if state == "missing":
        manifest.rename(manifest.with_suffix(".backup"))
    else:
        manifest.write_text("{" if state == "truncated" else "{}", encoding="utf-8")
    try:
        assert not eng.allows(ASSET)
    except RoxError:
        return


def test_cli_scope_matches_python_default(tmp_path):
    directory = str(tmp_path / "cli")
    rc = cli.main(["engagement", "new", directory])
    if rc == 0:
        assert not Engagement.load(directory).allows(ASSET)


def test_stale_handover_cannot_cancel_stop(eng):
    other = Engagement.load(eng.workdir)
    eng.emergency_stop(reason="review")
    try:
        other.set_operator("Operator B")
    except RoxError:
        pass
    assert Engagement.load(eng.workdir).authorization.emergency_stopped


def test_stale_session_cannot_close_pending_work(eng):
    other = Engagement.load(eng.workdir)
    assert not other.cleanup.outstanding()
    eng.register_cleanup("Pending task")
    try:
        other.close()
    except RoxError:
        pass
    reopened = Engagement.load(eng.workdir)
    assert reopened.closed_at is None
    assert reopened.cleanup.outstanding()


@pytest.mark.parametrize("group", ["findings", "cleanup"])
def test_two_sessions_preserve_records_or_signal_conflict(eng, group):
    other = Engagement.load(eng.workdir)
    assert not getattr(other, group).list()
    method = "add_finding" if group == "findings" else "register_cleanup"
    getattr(eng, method)("First")
    expected = {"First", "Second"}
    try:
        getattr(other, method)("Second")
    except RoxError:
        expected = {"First"}
    rows = getattr(Engagement.load(eng.workdir), group).list()
    field = "title" if group == "findings" else "description"
    assert {getattr(row, field) for row in rows} == expected


def test_redacted_json_covers_retest_notes(eng):
    marker = "qa@example.invalid"
    finding = eng.add_finding("Synthetic issue", description=marker)
    eng.retest_finding(finding.id, "remediated", note=marker)
    assert marker not in eng.report(fmt="json", redact=True)


def test_duplicate_honors_requested_storage_policy(eng, tmp_path):
    pytest.importorskip("cryptography")
    fixture = tmp_path / "sample.txt"
    fixture.write_text("Synthetic evidence", encoding="utf-8")
    first = eng.add_evidence(str(fixture))
    assert not first.encrypted
    key = EvidenceVault.new_key()
    try:
        second = eng.add_evidence(str(fixture), encrypt=True, key=key)
    except RoxError:
        return
    assert second.encrypted
    assert eng.evidence.verify(second.id, key=key)


def test_replacement_does_not_inherit_another_engagement(eng, tmp_path):
    fixture = tmp_path / "sample.txt"
    fixture.write_text("Synthetic data", encoding="utf-8")
    eng.add_evidence(str(fixture))
    eng.register_cleanup("Old task")
    eng.add_finding("Old finding")
    try:
        replacement = Engagement.create(
            "Replacement", scope=[ASSET], workdir=eng.workdir, overwrite=True
        )
    except RoxError:
        return
    assert not replacement.evidence.list()
    assert not replacement.cleanup.list()
    assert not replacement.findings.list()


def test_invalid_text_has_a_structured_ledger_outcome(tmp_path):
    path = tmp_path / "journal.jsonl"
    path.write_bytes(bytes([255]))
    try:
        result = OperationLedger(str(path)).verify_detailed()
    except RoxError:
        return
    assert result.state.value in {"MALFORMED", "UNREADABLE"}
