"""Tests for yubikey_linux.core.transaction (files only under tmp_path)."""

import json
import os
import stat

import pytest

from yubikey_linux.core.errors import CommandError, ConfigurationError, TransactionError
from yubikey_linux.core.runner import DryRunRunner, ScriptedRunner
from yubikey_linux.core.transaction import (CaptureToFileChange, Change, CommandChange, FileContentChange,
                                            Journal, ManagedBlockChange, Plan, Transaction, change_from_record,
                                            revert_entry)

B = "# BEGIN yubikey-linux:blk"
E = "# END yubikey-linux:blk"


class Recorder(Change):
    """Change that logs apply/rollback order and can fail on demand."""

    def __init__(self, name, log, fail=None, rollback_fail=False, root=False):
        self.name, self.log, self.fail, self.rollback_fail = name, log, fail, rollback_fail
        self.requires_root = root

    def describe(self):
        return f"rec {self.name}"

    def apply(self, runner):
        if self.fail:
            raise self.fail
        self.log.append(("apply", self.name))

    def rollback(self, runner):
        self.log.append(("rollback", self.name))
        if self.rollback_fail:
            raise RuntimeError("cannot undo")

    def to_record(self):
        return {"type": "command", "argv": ["rec", self.name], "undo": None}


def backups(d):
    return [p for p in d.iterdir() if ".ykl-" in p.name]


# ------------------------------------------------------------------ FileContentChange
def test_file_change_new_file_and_rollback(tmp_path):
    p = tmp_path / "sub" / "f.conf"
    c = FileContentChange(str(p), "new\n", 0o600)
    c.apply(ScriptedRunner())
    assert p.read_text() == "new\n" and stat.S_IMODE(p.stat().st_mode) == 0o600
    assert c.to_record()["existed"] is False and c.to_record()["previous"] is None
    c.rollback(ScriptedRunner())
    assert not p.exists()
    c.rollback(ScriptedRunner())  # idempotent


def test_file_change_existing_backup_and_restore(tmp_path):
    p = tmp_path / "f"
    p.write_text("old\n")
    c = FileContentChange(str(p), "new\n")
    c.apply(ScriptedRunner())
    assert p.read_text() == "new\n" and len(backups(tmp_path)) == 1
    c.rollback(ScriptedRunner())
    assert p.read_text() == "old\n"


def test_file_change_rollback_before_apply_noop(tmp_path):
    p = tmp_path / "f"
    p.write_text("x")
    FileContentChange(str(p), "y").rollback(ScriptedRunner())
    assert p.read_text() == "x"


def test_file_change_describe_preview(tmp_path):
    p = tmp_path / "f"
    p.write_text("a\n")
    c = FileContentChange(str(p), "b\n")
    assert c.describe() == f"write {p}"
    prev = c.preview()
    assert "-a" in prev and "+b" in prev
    same = FileContentChange(str(p), "a\n")
    assert same.preview() == f"(no change to {p})\n"


def test_file_change_preview_new_file(tmp_path):
    prev = FileContentChange(str(tmp_path / "n"), "x\n").preview()
    assert "+x" in prev


# ------------------------------------------------------------------ ManagedBlockChange
def test_block_insert_into_new_file_and_rollback_deletes(tmp_path):
    p = tmp_path / "pam"
    c = ManagedBlockChange(str(p), "blk", "auth x")
    c.apply(ScriptedRunner())
    assert p.read_text() == f"{B}\nauth x\n{E}\n"
    rec = c.to_record()
    assert rec["file_existed"] is False and rec["previous_body"] is None and rec["type"] == "block"
    c.rollback(ScriptedRunner())
    assert not p.exists()


def test_block_insert_existing_file_rollback_restores(tmp_path):
    p = tmp_path / "pam"
    p.write_text("a\nb\n")
    c = ManagedBlockChange(str(p), "blk", "body", position="after", anchor="^a$")
    c.apply(ScriptedRunner())
    assert p.read_text() == f"a\n{B}\nbody\n{E}\nb\n"
    assert len(backups(tmp_path)) == 1
    c.rollback(ScriptedRunner())
    assert p.read_text() == "a\nb\n"


def test_block_replace_and_rollback_previous_body(tmp_path):
    p = tmp_path / "f"
    p.write_text(f"x\n{B}\nold\n{E}\n")
    c = ManagedBlockChange(str(p), "blk", "new")
    c.apply(ScriptedRunner())
    assert "new" in p.read_text() and "old" not in p.read_text()
    c.rollback(ScriptedRunner())
    assert p.read_text() == f"x\n{B}\nold\n{E}\n"


def test_block_remove_and_rollback_reinserts(tmp_path):
    p = tmp_path / "f"
    p.write_text(f"x\n{B}\nold\n{E}\n")
    c = ManagedBlockChange(str(p), "blk", None)
    assert c.describe().startswith("remove block 'blk'")
    c.apply(ScriptedRunner())
    assert p.read_text() == "x\n"
    c.rollback(ScriptedRunner())
    assert get_body(p) == "old"


def get_body(p):
    from yubikey_linux.core.managed_block import get_block
    return get_block(p.read_text(), "blk")


def test_block_unchanged_no_write_no_backup(tmp_path):
    p = tmp_path / "f"
    p.write_text(f"{B}\nsame\n{E}\n")
    mtime = p.stat().st_mtime_ns
    ManagedBlockChange(str(p), "blk", "same").apply(ScriptedRunner())
    assert p.stat().st_mtime_ns == mtime and backups(tmp_path) == []


def test_block_rollback_not_applied_noop(tmp_path):
    p = tmp_path / "f"
    p.write_text("keep")
    ManagedBlockChange(str(p), "blk", "x").rollback(ScriptedRunner())
    assert p.read_text() == "keep"


def test_block_corrupted_raises_configuration_error(tmp_path):
    p = tmp_path / "f"
    p.write_text(f"{B}\nno end\n")
    with pytest.raises(ConfigurationError):
        ManagedBlockChange(str(p), "blk", "x").apply(ScriptedRunner())
    assert p.read_text() == f"{B}\nno end\n"


def test_block_preview_and_describe(tmp_path):
    p = tmp_path / "f"
    c = ManagedBlockChange(str(p), "blk", "body")
    assert c.describe() == f"update block 'blk' in {p}"
    assert f"+{B}" in c.preview()


def test_block_mode_applied(tmp_path):
    p = tmp_path / "f"
    ManagedBlockChange(str(p), "blk", "b", mode=0o640).apply(ScriptedRunner())
    assert stat.S_IMODE(p.stat().st_mode) == 0o640


# ------------------------------------------------------------------ CommandChange
def test_command_change_apply_and_undo():
    r = ScriptedRunner().add(["systemctl"])
    c = CommandChange(["systemctl", "enable", "x"], undo=["systemctl", "disable", "x"], description="enable x")
    c.rollback(r)
    assert r.calls == []  # not applied yet
    c.apply(r)
    assert r.calls[0].check is True
    c.rollback(r)
    assert r.commands() == [["systemctl", "enable", "x"], ["systemctl", "disable", "x"]]
    assert r.calls[1].check is False


def test_command_change_no_undo_rollback_noop():
    r = ScriptedRunner().add(["x"])
    c = CommandChange(["x"])
    c.apply(r)
    c.rollback(r)
    assert len(r.calls) == 1


def test_command_change_failure_raises():
    r = ScriptedRunner().add(["x"], returncode=1, stderr="nope")
    with pytest.raises(CommandError):
        CommandChange(["x"]).apply(r)


def test_command_change_describe_redacts():
    c = CommandChange(["ykman", "--pin", "123456"], secrets=["123456"])
    assert c.describe() == "run ykman --pin ***"
    c2 = CommandChange(["ykman", "--pin", "123456"], secrets=["123456"], description="set pin")
    assert c2.describe() == "set pin: ykman --pin ***"
    assert c.to_record()["argv"] == ["ykman", "--pin", "***"]


def test_command_change_passes_spec_fields():
    r = ScriptedRunner().add(["x"])
    CommandChange(["x"], interactive=True, timeout=5, input_text="in", secrets=["s"]).apply(r)
    s = r.calls[0]
    assert s.interactive and s.timeout == 5 and s.input_text == "in" and s.secrets == ("s",)


def test_command_change_undo_factory():
    r = ScriptedRunner().add(["git"])
    c = CommandChange(["git", "config", "k", "v"], undo_factory=lambda run: ["git", "config", "k", "old"])
    c.apply(r)
    assert c.undo == ["git", "config", "k", "old"]
    assert c.to_record()["undo"] == ["git", "config", "k", "old"]


# ------------------------------------------------------------------ CaptureToFileChange
def test_capture_to_file(tmp_path):
    p = tmp_path / "pub.asc"
    r = ScriptedRunner().add(["gpg", "--export"], "KEY\n")
    c = CaptureToFileChange(["gpg", "--export"], str(p), 0o600, description="export")
    assert c.describe() == f"export: gpg --export > {p}"
    c.apply(r)
    assert p.read_text() == "KEY\n" and stat.S_IMODE(p.stat().st_mode) == 0o600
    assert c.to_record()["type"] == "file"
    c.rollback(r)
    assert not p.exists()


def test_capture_empty_output_raises(tmp_path):
    p = tmp_path / "f"
    with pytest.raises(CommandError):
        CaptureToFileChange(["x"], str(p)).apply(ScriptedRunner().add(["x"], "  \n"))
    assert not p.exists()


def test_capture_default_description(tmp_path):
    assert CaptureToFileChange(["a"], str(tmp_path / "f")).describe().startswith("save output: a >")


# ------------------------------------------------------------------ change_from_record
def test_change_from_record_types(tmp_path):
    assert isinstance(change_from_record({"type": "file", "path": "/x"}), FileContentChange)
    assert isinstance(change_from_record({"type": "block", "path": "/x", "block_id": "b"}), ManagedBlockChange)
    assert isinstance(change_from_record({"type": "command", "argv": ["x"]}), CommandChange)
    with pytest.raises(ValueError):
        change_from_record({"type": "mystery"})
    with pytest.raises(ValueError):
        change_from_record({})


def test_record_roundtrip_file(tmp_path):
    p = tmp_path / "f"
    p.write_text("orig")
    c = FileContentChange(str(p), "changed")
    c.apply(ScriptedRunner())
    rec = json.loads(json.dumps(c.to_record()))
    change_from_record(rec).rollback(ScriptedRunner())
    assert p.read_text() == "orig"


def test_record_roundtrip_block(tmp_path):
    p = tmp_path / "f"
    p.write_text("a\n")
    c = ManagedBlockChange(str(p), "blk", "body")
    c.apply(ScriptedRunner())
    change_from_record(json.loads(json.dumps(c.to_record()))).rollback(ScriptedRunner())
    assert p.read_text() == "a\n"


def test_record_roundtrip_command():
    r = ScriptedRunner().add(["x"])
    rebuilt = change_from_record({"type": "command", "argv": ["x"], "undo": ["undo-x"]})
    rebuilt.rollback(r)
    assert r.commands() == [["undo-x"]]


# ------------------------------------------------------------------ Plan
def test_plan_properties_and_render():
    log = []
    p = Plan("pam", "configure pam", [Recorder("a", log), Recorder("b", log, root=True)],
             manual_steps=["touch key"], warnings=["careful"], options={"pin": "1234", "PUK_PIN": "9", "mode": "x"})
    assert p.requires_root and not p.empty
    text = p.render()
    assert "Plan for 'pam': configure pam" in text
    assert "  ! careful" in text and "  1. rec a" in text and "  2. rec b [root]" in text
    assert "  - touch key" in text
    d = p.to_dict()
    assert d["options"] == {"mode": "x"}
    assert d["requires_root"] is True and d["changes"][1]["requires_root"] is True
    assert d["manual_steps"] == ["touch key"] and d["warnings"] == ["careful"]


def test_plan_empty():
    p = Plan("u", "s")
    assert p.empty and not p.requires_root and p.render() == "Plan for 'u': s"


# ------------------------------------------------------------------ Journal
def test_journal_absent_corrupted_nonlist(tmp_path):
    j = Journal(tmp_path / "j.json")
    assert j.load() == []
    (tmp_path / "j.json").write_text("{not json")
    assert j.load() == []
    (tmp_path / "j.json").write_text('{"a": 1}')
    assert j.load() == []


def test_journal_append_mode_and_active(tmp_path):
    jp = tmp_path / "state" / "journal.json"
    j = Journal(jp)
    j.append({"id": "1", "usage": "pam"})
    j.append({"id": "2", "usage": "ssh"})
    assert stat.S_IMODE(jp.stat().st_mode) == 0o600
    assert [e["id"] for e in j.active()] == ["1", "2"]
    assert [e["id"] for e in j.active("ssh")] == ["2"]
    j.mark_reverted("1")
    assert [e["id"] for e in j.active()] == ["2"]
    assert j.load()[0]["reverted"]
    j.mark_reverted("unknown")
    assert len(j.load()) == 2


# ------------------------------------------------------------------ Transaction
def test_transaction_success_journal_and_events(tmp_path):
    log, events = [], []
    j = Journal(tmp_path / "j.json")
    plan = Plan("u", "s", [Recorder("a", log), Recorder("b", log)])
    tx = Transaction(plan, ScriptedRunner(), j, on_event=lambda t, p: events.append((t, p)))
    tid = tx.execute()
    assert tid == tx.id and len(tid) == 12
    assert log == [("apply", "a"), ("apply", "b")]
    entry = j.load()[0]
    assert entry["id"] == tid and entry["usage"] == "u" and len(entry["changes"]) == 2
    assert events == [("transaction.applied", {"id": tid, "usage": "u"})]


def test_transaction_failure_rolls_back_in_reverse(tmp_path):
    log, events = [], []
    j = Journal(tmp_path / "j.json")
    plan = Plan("u", "s", [Recorder("a", log), Recorder("b", log), Recorder("c", log, fail=OSError("io")),
                           Recorder("d", log)])
    tx = Transaction(plan, ScriptedRunner(), j, on_event=lambda t, p: events.append(t))
    with pytest.raises(TransactionError) as ei:
        tx.execute()
    assert log == [("apply", "a"), ("apply", "b"), ("rollback", "b"), ("rollback", "a")]
    assert ei.value.rolled_back is True and "'rec c' failed: io" in str(ei.value)
    assert ei.value.exit_code == 9
    assert j.load() == [] and events == ["transaction.rolled_back"] and tx.applied == []


def test_transaction_rollback_failure_reported_and_continues():
    log = []
    plan = Plan("u", "s", [Recorder("a", log), Recorder("b", log, rollback_fail=True),
                           Recorder("c", log, fail=CommandError("x"))])
    with pytest.raises(TransactionError) as ei:
        Transaction(plan, ScriptedRunner()).execute()
    assert ei.value.rolled_back is False
    assert log[-2:] == [("rollback", "b"), ("rollback", "a")]


def test_transaction_includes_command_stderr():
    r = ScriptedRunner().add(["bad"], returncode=1, stderr="  permission denied \n")
    with pytest.raises(TransactionError) as ei:
        Transaction(Plan("u", "s", [CommandChange(["bad"])]), r).execute()
    assert str(ei.value).endswith("-- permission denied")


def test_transaction_real_files_rollback(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.write_text("A0")
    r = ScriptedRunner().add(["fail"], returncode=2)
    plan = Plan("u", "s", [FileContentChange(str(a), "A1"), ManagedBlockChange(str(b), "blk", "x"),
                           CommandChange(["fail"])])
    with pytest.raises(TransactionError) as ei:
        Transaction(plan, r).execute()
    assert ei.value.rolled_back
    assert a.read_text() == "A0" and not b.exists()


def test_transaction_without_journal():
    assert Transaction(Plan("u", "s", []), ScriptedRunner()).execute()


def test_transaction_dry_run_runner(tmp_path):
    d = DryRunRunner()
    Transaction(Plan("u", "s", [CommandChange(["systemctl", "restart", "pcscd"])]), d).execute()
    assert d.recorded == [["systemctl", "restart", "pcscd"]]


def test_transaction_ids_unique():
    ids = {Transaction(Plan("u", "s"), ScriptedRunner()).id for _ in range(50)}
    assert len(ids) == 50


# ------------------------------------------------------------------ revert_entry
def test_revert_entry_reverse_order_and_errors(tmp_path):
    a = tmp_path / "a"
    a.write_text("orig")
    j = Journal(tmp_path / "j.json")
    r = ScriptedRunner().add(["cmd"]).add(["undo"])
    plan = Plan("u", "s", [FileContentChange(str(a), "new"), CommandChange(["cmd"], undo=["undo"])])
    Transaction(plan, r, j).execute()
    entry = j.load()[0]
    entry["changes"].append({"type": "bogus"})
    errors = revert_entry(entry, r)
    assert a.read_text() == "orig"
    assert r.commands()[-1] == ["undo"]
    assert len(errors) == 1 and errors[0].startswith("bogus")


def test_revert_entry_empty():
    assert revert_entry({}, ScriptedRunner()) == []
