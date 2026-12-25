"""Permanent regression coverage for the 0.7.11 ledger reliability contract.

Covers: refusal to append to a damaged/unreadable chain without mutation; safe
delimiting so two records never merge on one line; the LedgerDurabilityError
signal on a failed fsync (for both record() and record_event()); lock release
after failure (checked with a bounded independent process); and a higher-level
case where previously-committed state survives a ledger durability error.

Synthetic data in temporary directories only.
"""
import errno
import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from roxlib.exceptions import LedgerDurabilityError, LedgerError
from roxlib.ledger import OperationLedger
from roxlib.ledger import ledger as impl


def _new(tmp_path) -> OperationLedger:
    log = OperationLedger(str(tmp_path / "records.jsonl"))
    log.record_event(action="first", actor="test")
    return log


# --------------------------------------------------------------------------- #
# Starting a chain                                                            #
# --------------------------------------------------------------------------- #

def test_missing_file_starts_chain(tmp_path):
    log = OperationLedger(str(tmp_path / "none.jsonl"))
    log.record_event(action="first", actor="test")
    assert OperationLedger(str(tmp_path / "none.jsonl")).verify()


def test_genuinely_empty_file_starts_chain(tmp_path):
    p = tmp_path / "empty.jsonl"
    p.write_text("   \n", encoding="utf-8")  # whitespace only
    log = OperationLedger(str(p))
    log.record_event(action="first", actor="test")
    assert OperationLedger(str(p)).verify()
    assert [r.action for r in OperationLedger(str(p)).entries()] == ["first"]


# --------------------------------------------------------------------------- #
# Refusal to append to a damaged chain, without mutating it                   #
# --------------------------------------------------------------------------- #

def _assert_refused_without_mutation(log):
    before = Path(log.path).read_bytes()
    with pytest.raises((LedgerError, OSError)):
        log.record_event(action="second", actor="test")
    assert Path(log.path).read_bytes() == before
    assert [r.action for r in log.entries()] == ["first"]


def test_refuse_on_torn_final_record(tmp_path):
    log = _new(tmp_path)
    with Path(log.path).open("ab") as fh:
        fh.write(b'{"action":"partial')  # torn, no newline
    assert not OperationLedger(log.path).verify()
    _assert_refused_without_mutation(log)


def test_refuse_on_unreadable_bytes(tmp_path):
    log = _new(tmp_path)
    with Path(log.path).open("ab") as fh:
        fh.write(b"\xff\n")  # invalid UTF-8
    assert not OperationLedger(log.path).verify()
    _assert_refused_without_mutation(log)


def test_refuse_on_disk_read_error(tmp_path):
    log = _new(tmp_path)
    failure = OSError(errno.EIO, "simulated read failure")
    with patch.object(impl, "read_text_retry", side_effect=failure) as reader:
        _assert_refused_without_mutation(log)
        assert reader.called
    assert OperationLedger(log.path).verify()  # intact once the reader recovers


def test_refuse_on_malformed_non_object_line(tmp_path):
    log = _new(tmp_path)
    with Path(log.path).open("a", encoding="utf-8") as fh:
        fh.write("[1, 2, 3]\n")  # valid JSON, not a record object
    _assert_refused_without_mutation(log)


def test_refuse_on_missing_required_fields(tmp_path):
    log = _new(tmp_path)
    with Path(log.path).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"action": "x", "hash": "abc"}) + "\n")  # missing fields
    _assert_refused_without_mutation(log)


def test_refuse_on_broken_hash_chain(tmp_path):
    log = _new(tmp_path)
    raw = Path(log.path).read_text(encoding="utf-8").strip()
    obj = json.loads(raw)
    obj["hash"] = "0" * 64  # tamper: hash no longer matches payload
    Path(log.path).write_text(json.dumps(obj) + "\n", encoding="utf-8")
    assert not OperationLedger(log.path).verify()
    _assert_refused_without_mutation(log)


# --------------------------------------------------------------------------- #
# Missing final newline must never merge two records                          #
# --------------------------------------------------------------------------- #

def test_missing_newline_is_safely_delimited(tmp_path):
    log = _new(tmp_path)
    data = Path(log.path).read_bytes().rstrip(b"\r\n")  # complete record, no newline
    Path(log.path).write_bytes(data)
    assert OperationLedger(log.path).verify()
    log.record_event(action="second", actor="test")
    reopened = OperationLedger(log.path)
    assert reopened.verify(), "two JSON objects must not share a line"
    assert [r.action for r in reopened.entries()] == ["first", "second"]


# --------------------------------------------------------------------------- #
# Durability signal on a failed fsync                                         #
# --------------------------------------------------------------------------- #

def _assert_sync_contract(log, call):
    proxy = Mock(wraps=os)
    failure = OSError(errno.EIO, "simulated sync failure")
    proxy.fsync.side_effect = failure
    with patch.object(impl, "os", proxy):
        with pytest.raises(LedgerDurabilityError) as ei:
            call()
    exc = ei.value
    assert proxy.fsync.call_count == 1
    assert isinstance(exc, LedgerError)          # hierarchy preserved
    assert exc.synced is False
    assert exc.__cause__ is failure              # original OSError preserved
    assert log._lock.locked() is False           # both locks released before raise
    # reflected once in memory, and the row is on disk and verifiable
    assert [r.action for r in log.entries()] == ["first", "second"]
    assert exc.record.hash == OperationLedger(log.path).entries()[-1].hash
    # a subsequent independent append continues the chain cleanly
    OperationLedger(log.path).record_event(action="third", actor="test")
    final = OperationLedger(log.path)
    assert final.verify()
    assert [r.action for r in final.entries()] == ["first", "second", "third"]


def test_record_event_fsync_failure_signals_durability(tmp_path):
    log = _new(tmp_path)
    _assert_sync_contract(log, lambda: log.record_event(action="second", actor="test"))


def test_record_fsync_failure_signals_durability(tmp_path):
    log = _new(tmp_path)
    item = Mock()
    item.to_dict.return_value = {"action": "second"}
    _assert_sync_contract(log, lambda: log.record(item, actor="test"))


def test_durability_error_message_has_no_record_contents(tmp_path):
    log = _new(tmp_path)
    proxy = Mock(wraps=os)
    proxy.fsync.side_effect = OSError(errno.EIO, "boom")
    secret = "sekret-note-should-not-leak"
    with patch.object(impl, "os", proxy):
        with pytest.raises(LedgerDurabilityError) as ei:
            log.record_event(action="second", actor="test", note=secret)
    assert secret not in str(ei.value)


def test_early_write_failure_is_distinct_from_durability(tmp_path):
    # A failure during flush (output already started) propagates its original
    # error, NOT LedgerDurabilityError; we never claim the row is absent.
    log = _new(tmp_path)
    original = Path.open

    def failing_open(path, *a, **k):
        fh = original(path, *a, **k)
        mode = a[0] if a else k.get("mode", "")
        if str(path) == log.path and "a" in mode:
            real_flush = fh.flush

            def flush_then_fail():
                real_flush()
                raise OSError(errno.EIO, "synthetic flush failure")

            fh.flush = flush_then_fail
        return fh

    with patch.object(Path, "open", failing_open):
        with pytest.raises(OSError):
            log.record_event(action="second", actor="test")
    # the row may be readable (output started) — we do not assert absence
    assert OperationLedger(log.path).verify()


# --------------------------------------------------------------------------- #
# Lock availability after a durability failure (bounded independent process)  #
# --------------------------------------------------------------------------- #

def test_lock_free_after_durability_error_independent_process(tmp_path):
    log = _new(tmp_path)
    proxy = Mock(wraps=os)
    proxy.fsync.side_effect = OSError(errno.EIO, "sync fail")
    with patch.object(impl, "os", proxy):
        with pytest.raises(LedgerDurabilityError):
            log.record_event(action="second", actor="test")

    code = textwrap.dedent(
        f"""
        from roxlib.ledger import OperationLedger
        lg = OperationLedger(r{log.path!r})
        lg.record_event(action="from-subprocess", actor="other")
        assert lg.verify()
        print("OK")
        """
    )
    proc = subprocess.run(
        [sys.executable, "-I", "-c", code],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    assert "OK" in proc.stdout
    final = OperationLedger(log.path)
    assert final.verify()
    assert [r.action for r in final.entries()] == ["first", "second", "from-subprocess"]


# --------------------------------------------------------------------------- #
# Higher-level: previously-committed state survives a ledger durability error #
# --------------------------------------------------------------------------- #

def test_saved_finding_survives_ledger_durability_error(tmp_path):
    from roxlib import Engagement

    eng = Engagement.create(
        "Phoenix", client="ACME", operator="tester",
        scope=["*.acme.test"], workdir=str(tmp_path / "eng"),
    )
    finding = eng.add_finding("Weak TLS", severity="high", affected="web")  # state committed

    proxy = Mock(wraps=os)
    proxy.fsync.side_effect = OSError(errno.EIO, "sync fail")
    with patch.object(impl, "os", proxy):
        with pytest.raises(LedgerDurabilityError):
            eng.record_operation("post-finding operation")

    # The ledger error must NOT roll back the already-committed finding.
    reopened = Engagement.load(str(tmp_path / "eng"))
    assert reopened.findings.get(finding.id) is not None
    assert reopened.findings.get(finding.id).title == "Weak TLS"
    # And the operation row is on disk and the chain still verifies.
    assert reopened.verify()


# --------------------------------------------------------------------------- #
# Append consistent with verification across engagement ids                   #
# --------------------------------------------------------------------------- #

def test_append_refused_on_mismatched_engagement(tmp_path):
    path = str(tmp_path / "shared.jsonl")
    OperationLedger(path, engagement_id="one").record_event(action="first", actor="t")
    other = OperationLedger(path, engagement_id="two")
    assert not other.verify()
    before = Path(path).read_bytes()
    with pytest.raises(LedgerError):
        other.record_event(action="intrusion", actor="t")
    assert Path(path).read_bytes() == before
    assert OperationLedger(path, engagement_id="one").verify()


def test_same_engagement_two_handles_ok(tmp_path):
    path = str(tmp_path / "shared.jsonl")
    a = OperationLedger(path, engagement_id="one")
    a.record_event(action="first", actor="t")
    b = OperationLedger(path, engagement_id="one")
    b.record_event(action="second", actor="t")
    a.record_event(action="third", actor="t")
    final = OperationLedger(path, engagement_id="one")
    assert final.verify()
    assert [r.action for r in final.entries()] == ["first", "second", "third"]


def test_unbound_id_still_appends(tmp_path):
    # Legacy policy: an absent engagement id neither blocks nor is blocked.
    path = str(tmp_path / "shared.jsonl")
    OperationLedger(path, engagement_id="one").record_event(action="first", actor="t")
    OperationLedger(path).record_event(action="second", actor="t")  # no id bound
    assert OperationLedger(path).verify()


# --------------------------------------------------------------------------- #
# A transient lookup anomaly must not start a second chain                    #
# --------------------------------------------------------------------------- #

def test_transient_false_exists_does_not_restart_chain(tmp_path):
    log = _new(tmp_path)
    real = Path.exists
    misses = [True]

    def exists(self):
        if str(self) == log.path and misses:
            misses.pop()
            return False
        return real(self)

    before = Path(log.path).read_bytes()
    with patch.object(Path, "exists", exists):
        try:
            log.record_event(action="second", actor="test")
            refused = False
        except (LedgerError, OSError):
            refused = True
    reopened = OperationLedger(log.path)
    assert reopened.verify(), reopened.verify_detailed().to_dict()
    if refused:
        assert Path(log.path).read_bytes() == before
        assert len(log.entries()) == 1
    else:
        assert [r.action for r in reopened.entries()] == ["first", "second"]


def test_inconclusive_none_read_does_not_restart_chain(tmp_path):
    log = _new(tmp_path)
    real_read = impl.read_text_retry
    misses = [True]

    def transient(path, *a, **k):
        if Path(path) == Path(log.path) and misses:
            misses.pop()
            return None
        return real_read(path, *a, **k)

    before = Path(log.path).read_bytes()
    with patch.object(impl, "read_text_retry", transient):
        try:
            log.record_event(action="second", actor="test")
            refused = False
        except (LedgerError, OSError):
            refused = True
    reopened = OperationLedger(log.path)
    assert reopened.verify(), reopened.verify_detailed().to_dict()
    if refused:
        assert Path(log.path).read_bytes() == before
        assert len(log.entries()) == 1
    else:
        assert [r.action for r in reopened.entries()] == ["first", "second"]


# --------------------------------------------------------------------------- #
# CLI boundary: durability failure -> nonzero exit, safe guidance             #
# --------------------------------------------------------------------------- #

def test_operator_change_state_saved_on_sync_failure(tmp_path):
    from roxlib import Engagement

    eng = Engagement.create("Synthetic", operator="one", scope=["example.test"],
                            workdir=str(tmp_path / "eng"))
    proxy = Mock(wraps=os)
    proxy.fsync.side_effect = OSError(errno.EIO, "sync fail")
    with patch.object(impl, "os", proxy):
        with pytest.raises(LedgerDurabilityError) as ei:
            eng.set_operator("two")
    assert ei.value.record.action == "operator_changed"
    current = Engagement.load(str(tmp_path / "eng"))
    assert current.operator == "two"
    assert [r.action for r in current.ledger.entries()].count("operator_changed") == 1
    assert current.verify()


def test_cli_close_reports_sync_failure_without_traceback(tmp_path):
    import io
    from contextlib import redirect_stderr, redirect_stdout

    from roxlib import Engagement, cli

    engdir = str(tmp_path / "eng")
    Engagement.create("Synthetic", operator="one", scope=["example.test"], workdir=engdir)
    out, err = io.StringIO(), io.StringIO()
    proxy = Mock(wraps=os)
    proxy.fsync.side_effect = OSError(errno.EIO, "sync fail")
    with redirect_stdout(out), redirect_stderr(err), patch.object(impl, "os", proxy):
        code = cli.main(["engagement", "close", engdir, "--reason", "PRIVATE_MARKER"])
    assert isinstance(code, int) and code != 0
    message = (out.getvalue() + err.getvalue()).lower()
    assert "private_marker" not in message
    assert "traceback" not in message
    assert any(w in message for w in ("sync", "durability", "uncertain", "unconfirmed"))
    assert any(w in message for w in ("reopen", "reconcile", "check", "inspect"))
    current = Engagement.load(engdir)
    assert current.closed_at
    assert [r.action for r in current.ledger.entries()].count("engagement_closed") == 1


# --------------------------------------------------------------------------- #
# A pre-existing damaged ledger blocks an ordinary close BEFORE the manifest  #
# --------------------------------------------------------------------------- #

def _torn(engdir):
    from roxlib import Engagement

    eng = Engagement.create("Demo", operator="one", scope=["example.test"], workdir=engdir)
    eng.record_operation("op")  # one healthy ledger record
    lp = Path(eng.ledger.path)
    with lp.open("ab") as fh:
        fh.write(b'{"action": "incomplete')  # torn final record
    return eng, lp


def test_close_refused_before_manifest_on_damaged_ledger(tmp_path):
    from roxlib import Engagement

    engdir = str(tmp_path / "eng")
    eng, lp = _torn(engdir)
    before = lp.read_bytes()
    with pytest.raises(LedgerError):
        eng.close()
    assert eng.closed_at is None               # in-memory state not mutated
    assert lp.read_bytes() == before           # ledger bytes untouched
    reloaded = Engagement.load(engdir)
    assert reloaded.closed_at is None          # manifest not committed


def test_cli_close_handles_preexisting_damaged_ledger(tmp_path):
    import io
    from contextlib import redirect_stderr, redirect_stdout

    from roxlib import Engagement, cli

    engdir = str(tmp_path / "eng")
    _eng, lp = _torn(engdir)
    before = lp.read_bytes()
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(["engagement", "close", engdir, "--reason", "PRIVATE_MARKER"])
    assert isinstance(code, int) and code != 0
    assert lp.read_bytes() == before
    combined = out.getvalue() + err.getvalue()
    assert "PRIVATE_MARKER" not in combined
    assert "Traceback" not in combined
    assert "[+] Engagement closed" not in out.getvalue()
    assert "ledger" in err.getvalue().lower()
    assert any(w in err.getvalue().lower() for w in ("verify", "check", "reconcile", "inspect", "reopen"))
    assert Engagement.load(engdir).closed_at is None


# --------------------------------------------------------------------------- #
# An empty-string read of a non-empty file must not restart the chain         #
# --------------------------------------------------------------------------- #

def test_empty_string_read_of_nonempty_file_does_not_restart_chain(tmp_path):
    log = _new(tmp_path)
    before = Path(log.path).read_bytes()
    real = impl.read_text_retry
    injected = []

    def transient(path, *a, **k):
        if Path(path) == Path(log.path) and not injected:
            injected.append(True)
            return ""  # one empty read of a file whose bytes are non-empty
        return real(path, *a, **k)

    with patch.object(impl, "read_text_retry", transient):
        try:
            log.record_event(action="second", actor="test")
            refused = False
        except (LedgerError, OSError):
            refused = True
    check = OperationLedger(log.path)
    assert check.verify(), check.verify_detailed().to_dict()
    if refused:
        assert Path(log.path).read_bytes() == before
        assert len(log.entries()) == 1
    else:
        assert [r.action for r in check.entries()] == ["first", "second"]


def test_failed_byte_confirmation_never_restarts_chain(tmp_path):
    # An empty text read whose confirming read_bytes FAILS is inconclusive, not
    # evidence of emptiness: the chain must never be restarted on that basis.
    log = _new(tmp_path)
    before = Path(log.path).read_bytes()
    real_text = impl.read_text_retry
    real_bytes = Path.read_bytes
    reads = []

    def empty_once(p, *a, **k):
        if Path(p) == Path(log.path) and not reads:
            reads.append(True)
            return ""
        return real_text(p, *a, **k)

    def fail_confirm(self):
        if Path(self) == Path(log.path):
            raise OSError(errno.EIO, "synthetic confirm read failure")
        return real_bytes(self)

    with patch.object(impl, "read_text_retry", empty_once), patch.object(Path, "read_bytes", fail_confirm):
        try:
            log.record_event(action="second", actor="test")
            refused = False
        except (LedgerError, OSError):
            refused = True
    check = OperationLedger(log.path)
    assert check.verify(), check.verify_detailed().to_dict()
    if refused:
        assert Path(log.path).read_bytes() == before
        assert len(log.entries()) == 1
    else:
        assert [r.action for r in check.entries()] == ["first", "second"]


# --------------------------------------------------------------------------- #
# ensure_appendable must not trust a false "missing"; a saved stop that fails  #
# to log must not be reported as refused                                       #
# --------------------------------------------------------------------------- #

def test_false_missing_does_not_let_close_commit_over_damage(tmp_path):
    from roxlib import Engagement

    engdir = str(tmp_path / "eng")
    eng, lp = _torn(engdir)
    before = lp.read_bytes()
    real_exists = Path.exists
    misses = []

    def false_once(self):
        if Path(self) == lp and not misses:
            misses.append(True)
            return False
        return real_exists(self)

    with patch.object(Path, "exists", false_once):
        with pytest.raises(LedgerError):
            eng.close()
    assert lp.read_bytes() == before
    assert eng.closed_at is None
    assert Engagement.load(engdir).closed_at is None


def test_cli_stop_saved_but_unlogged_is_not_reported_as_refused(tmp_path):
    import io
    from contextlib import redirect_stderr, redirect_stdout

    from roxlib import Engagement, cli

    engdir = str(tmp_path / "eng")
    _eng, lp = _torn(engdir)
    before = lp.read_bytes()
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(["engagement", "stop", engdir, "--reason", "PRIVATE_MARKER"])
    # Emergency stop persisted before the (failed) ledger event:
    assert Engagement.load(engdir).authorization.emergency_stopped
    assert lp.read_bytes() == before            # ledger append refused, bytes intact
    assert code == 4
    combined = out.getvalue() + err.getvalue()
    assert "PRIVATE_MARKER" not in combined
    assert "the action was refused" not in err.getvalue().lower()
    assert "ledger" in err.getvalue().lower()
    assert any(w in err.getvalue().lower() for w in ("verify", "inspect", "reconcile", "reopen"))
