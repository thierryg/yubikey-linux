"""Rollback restores permission bits and exact block placement (journal round trip too)."""

import os

from yubikey_linux.core.runner import DryRunRunner, ScriptedRunner
from yubikey_linux.core.transaction import (FileContentChange, ManagedBlockChange, Plan, change_from_record)


def _mode(p):
    return os.stat(p).st_mode & 0o7777


def test_file_change_rollback_restores_mode(tmp_path):
    f = tmp_path / "config"
    f.write_text("old\n")
    os.chmod(f, 0o664)
    c = FileContentChange(str(f), "new\n", mode=0o600)
    c.apply(DryRunRunner(ScriptedRunner()))
    assert _mode(f) == 0o600
    c.rollback(DryRunRunner(ScriptedRunner()))
    assert f.read_text() == "old\n" and _mode(f) == 0o664


def test_file_change_journal_record_restores_mode(tmp_path):
    f = tmp_path / "config"
    f.write_text("old\n")
    os.chmod(f, 0o640)
    c = FileContentChange(str(f), "new\n", mode=0o644)
    c.apply(DryRunRunner(ScriptedRunner()))
    change_from_record(c.to_record()).rollback(DryRunRunner(ScriptedRunner()))
    assert f.read_text() == "old\n" and _mode(f) == 0o640


def test_block_rollback_restores_mode_and_exact_text(tmp_path):
    f = tmp_path / "pam"
    original = "auth a\n# BEGIN yubikey-linux:x\nold\n# END yubikey-linux:x\nauth b\n"
    f.write_text(original)
    os.chmod(f, 0o644)
    c = ManagedBlockChange(str(f), "x", None, mode=0o600)   # removal
    c.apply(DryRunRunner(ScriptedRunner()))
    assert "yubikey-linux:x" not in f.read_text()
    change_from_record(c.to_record()).rollback(DryRunRunner(ScriptedRunner()))
    assert f.read_text() == original            # back in the middle, not at the end
    assert _mode(f) == 0o644


def test_block_rollback_falls_back_when_file_changed(tmp_path):
    f = tmp_path / "conf"
    f.write_text("a\n")
    c = ManagedBlockChange(str(f), "y", "body")
    c.apply(DryRunRunner(ScriptedRunner()))
    f.write_text(f.read_text() + "edited by the admin\n")
    c.rollback(DryRunRunner(ScriptedRunner()))
    text = f.read_text()
    assert "yubikey-linux:y" not in text and "edited by the admin" in text


def test_block_new_file_removed_on_rollback(tmp_path):
    f = tmp_path / "new.conf"
    c = ManagedBlockChange(str(f), "z", "body")
    c.apply(DryRunRunner(ScriptedRunner()))
    assert f.exists()
    c.rollback(DryRunRunner(ScriptedRunner()))
    assert not f.exists()


def test_plan_dict_has_no_previous_text_leak():
    p = Plan("u", "s")
    assert "previous_text" not in str(p.to_dict())


def test_dry_run_application_apply_writes_nothing(tmp_path):
    """Application.apply in dry-run records commands and file changes without touching disk."""
    from yubikey_linux.app import Application
    from yubikey_linux.core.transaction import CommandChange
    f = tmp_path / "x.conf"
    plan = Plan("u", "s", [FileContentChange(str(f), "data"), CommandChange(["true", "arg"])])
    app = Application.__new__(Application)
    app.dry_run = True
    app.runner = DryRunRunner()
    assert Application.apply(app, plan) == "dry-run"
    assert not f.exists()
    assert app.runner.recorded == [["#", f"write {f}"], ["true", "arg"]]


def test_journal_concurrent_appends_keep_every_entry(tmp_path):
    import threading
    from yubikey_linux.core.transaction import Journal
    j = Journal(tmp_path / "journal.json")
    threads = [threading.Thread(target=j.append, args=({"id": str(i), "usage": "u"},)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(int(e["id"]) for e in j.load()) == list(range(20))


def test_revert_failure_keeps_entry_active(tmp_path):
    from yubikey_linux.core.transaction import Journal
    j = Journal(tmp_path / "journal.json")
    j.append({"id": "t", "usage": "u"})
    j.mark_revert_failed("t", ["boom"])
    assert j.active()[0]["revert_errors"] == ["boom"]
    j.mark_reverted("t")
    assert j.active() == [] and "revert_errors" not in j.load()[0]


def test_dry_run_apply_calls_argv_methods(tmp_path):
    """Changes exposing argv() as a method (pamu2fcfg enrollment) are recorded, not crashed on."""
    from yubikey_linux.app import Application
    from yubikey_linux.usages.pam import U2fEnrollChange
    import inspect
    sig = inspect.signature(U2fEnrollChange.__init__)
    kwargs = {n: (str(tmp_path / "u2f_keys") if "file" in n else "alice" if n == "user" else
                  "pam://x" if n == "origin" else False)
              for n, p in sig.parameters.items() if n != "self" and p.default is inspect.Parameter.empty}
    change = U2fEnrollChange(**kwargs)
    app = Application.__new__(Application)
    app.dry_run, app.runner = True, DryRunRunner()
    Application.apply(app, Plan("pam", "s", [change]))
    assert app.runner.recorded[0][0] == "pamu2fcfg"
    assert not (tmp_path / "u2f_keys").exists()


def test_dry_run_revert_writes_nothing(tmp_path):
    from yubikey_linux.app import Application
    from yubikey_linux.core.transaction import Journal
    f = tmp_path / "conf"
    f.write_text("a\n")
    c = ManagedBlockChange(str(f), "b", "body")
    c.apply(DryRunRunner(ScriptedRunner()))
    j = Journal(tmp_path / "journal.json")
    j.append({"id": "t", "usage": "u", "changes": [c.to_record()]})
    after = f.read_text()
    app = Application.__new__(Application)
    app.dry_run, app.runner, app.journal = True, DryRunRunner(), j
    assert Application.revert(app) == {"t": []}
    assert f.read_text() == after and j.active()            # untouched, still active
    assert app.runner.recorded[0][:3] == ["#", "revert", "block"]
