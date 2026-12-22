"""Tests for yubikey_linux.core.runner (no real process is ever spawned)."""

import logging
import subprocess
import types

import pytest

from yubikey_linux.core import runner as R
from yubikey_linux.core.errors import CommandError, DependencyError
from yubikey_linux.core.runner import (REDACTED, CommandResult, CommandSpec, DryRunRunner, ScriptedRunner,
                                       SubprocessRunner, redact)


# ------------------------------------------------------------------ redact
@pytest.mark.parametrize("argv,secrets,expected", [
    (["ykman", "piv", "--pin", "123456"], ["123456"], ["ykman", "piv", "--pin", "***"]),
    (["x", "--pin=123456"], ["123456"], ["x", "--pin=***"]),
    (["a", "b"], [], ["a", "b"]),
    (["a", "b"], [""], ["a", "b"]),
    (["a", "s1s2"], ["s1", "s2"], ["a", "******"]),
    (["k", "abcabc"], ["abc"], ["k", "******"]),
    ([], ["x"], []),
])
def test_redact(argv, secrets, expected):
    assert redact(argv, secrets) == expected


def test_redact_does_not_mutate_input():
    argv = ["--pin", "1234"]
    redact(argv, ["1234"])
    assert argv == ["--pin", "1234"]


@pytest.mark.parametrize("text,secrets,expected", [
    ("wrong pin 1234", ["1234"], "wrong pin ***"),
    ("nothing", ["", None], "nothing"),
    ("a b", [], "a b"),
])
def test_scrub(text, secrets, expected):
    assert R._scrub(text, secrets) == expected


# ------------------------------------------------------------------ results / specs
@pytest.mark.parametrize("rc,ok", [(0, True), (1, False), (127, False), (-9, False)])
def test_result_ok(rc, ok):
    assert CommandResult(("x",), rc).ok is ok


def test_spec_defaults():
    s = CommandSpec(["x"])
    assert s.timeout == 60.0 and not s.check and not s.interactive and s.secrets == () and dict(s.env) == {}


# ------------------------------------------------------------------ ScriptedRunner
def test_scripted_longest_prefix_wins():
    r = ScriptedRunner().add(["ykman"], "generic").add(["ykman", "info"], "specific")
    assert r.call("ykman", "info").stdout == "specific"
    assert r.call("ykman", "list").stdout == "generic"


def test_scripted_unscripted_returns_127():
    r = ScriptedRunner()
    res = r.call("nope", "x")
    assert res.returncode == 127 and "not scripted" in res.stderr
    assert res.argv == ("nope", "x")


def test_scripted_records_calls_and_commands():
    r = ScriptedRunner().add(["a"])
    r.call("a", "1")
    r.call("b")
    assert r.commands() == [["a", "1"], ["b"]]
    assert isinstance(r.calls[0], CommandSpec)


def test_scripted_which_and_programs():
    r = ScriptedRunner(programs=["gpg"]).add(["ykman", "info"])
    assert r.which("gpg") == "/usr/bin/gpg"
    assert r.which("ykman") == "/usr/bin/ykman"
    assert r.which("fido2-token") is None


def test_scripted_responses_constructor():
    r = ScriptedRunner({("x",): CommandResult(("x",), 3, "o", "e")})
    res = r.call("x", "y")
    assert (res.returncode, res.stdout, res.stderr, res.argv) == (3, "o", "e", ("x", "y"))


def test_scripted_check_raises():
    r = ScriptedRunner().add(["x"], returncode=2, stderr="bad")
    with pytest.raises(CommandError) as ei:
        r.call("x", check=True)
    assert ei.value.returncode == 2 and ei.value.stderr == "bad" and ei.value.exit_code == 4


def test_output_returns_stdout_and_raises():
    r = ScriptedRunner().add(["ok"], "hello").add(["ko"], returncode=1)
    assert r.output("ok") == "hello"
    with pytest.raises(CommandError):
        r.output("ko")


def test_call_builds_spec():
    r = ScriptedRunner()
    r.call("a", "b", timeout=5, input_text="in", secrets=["s"], env={"K": "V"}, cwd="/tmp")
    spec = r.calls[0]
    assert spec.argv == ["a", "b"] and spec.timeout == 5 and spec.input_text == "in"
    assert spec.secrets == ("s",) and spec.env == {"K": "V"} and spec.cwd == "/tmp"


def test_require():
    r = ScriptedRunner(programs=["gpg"])
    assert r.require("gpg") == "/usr/bin/gpg"
    with pytest.raises(DependencyError) as ei:
        r.require("ykman", "install yubikey-manager")
    assert ei.value.hint == "install yubikey-manager" and ei.value.exit_code == 3
    with pytest.raises(DependencyError) as ei:
        r.require("ykman")
    assert ei.value.hint is None


# ------------------------------------------------------------------ DryRunRunner
def test_dry_run_records_redacted():
    d = DryRunRunner()
    res = d.run(CommandSpec(["ykman", "--pin", "999"], secrets=["999"]))
    assert res.ok and res.argv == ("ykman", "--pin", REDACTED)
    assert d.recorded == [["ykman", "--pin", "***"]]


def test_dry_run_which_default_and_delegate():
    assert DryRunRunner().which("anything") == "/usr/bin/anything"
    d = DryRunRunner(ScriptedRunner(programs=["gpg"]))
    assert d.which("gpg") == "/usr/bin/gpg" and d.which("x") is None


def test_dry_run_never_delegates_run():
    inner = ScriptedRunner()
    d = DryRunRunner(inner)
    d.call("rm", "-rf", "/")
    assert inner.calls == [] and d.recorded == [["rm", "-rf", "/"]]


def test_dry_run_check_does_not_raise():
    assert DryRunRunner().call("x", check=True).returncode == 0


# ------------------------------------------------------------------ SubprocessRunner (mocked)
class FakeRun:
    def __init__(self, rc=0, stdout="", stderr="", exc=None):
        self.rc, self.stdout, self.stderr, self.exc = rc, stdout, stderr, exc
        self.calls = []

    def __call__(self, argv, **kw):
        self.calls.append((argv, kw))
        if self.exc:
            raise self.exc
        return types.SimpleNamespace(returncode=self.rc, stdout=self.stdout, stderr=self.stderr)


@pytest.fixture
def sub(monkeypatch):
    fake = FakeRun()
    monkeypatch.setattr(R.subprocess, "run", fake)
    monkeypatch.setattr(R.shutil, "which", lambda prog, path=None: f"/opt/bin/{prog}")
    return fake


def test_subprocess_empty_command():
    with pytest.raises(ValueError):
        SubprocessRunner().run(CommandSpec([]))


def test_subprocess_missing_program(monkeypatch):
    monkeypatch.setattr(R.shutil, "which", lambda prog, path=None: None)
    with pytest.raises(DependencyError):
        SubprocessRunner().run(CommandSpec(["ghost"]))


def test_subprocess_basic(sub):
    sub.stdout = "out"
    res = SubprocessRunner().run(CommandSpec(["ykman", "info"], input_text="x", timeout=7))
    argv, kw = sub.calls[0]
    assert argv == ["/opt/bin/ykman", "info"]
    assert kw["env"]["LC_ALL"] == "C" and kw["env"]["LANG"] == "C"
    assert kw["input"] == "x" and kw["timeout"] == 7 and kw["capture_output"] and kw["text"]
    assert "shell" not in kw
    assert res.ok and res.stdout == "out" and res.argv == ("ykman", "info")


def test_subprocess_absolute_path_not_resolved(sub, monkeypatch):
    monkeypatch.setattr(R.shutil, "which", lambda *a, **k: pytest.fail("which called"))
    SubprocessRunner().run(CommandSpec(["/usr/bin/true"]))
    assert sub.calls[0][0] == ["/usr/bin/true"]


def test_subprocess_env_override(sub):
    SubprocessRunner().run(CommandSpec(["x"], env={"LC_ALL": "fr_FR.UTF-8", "FOO": "1"}))
    env = sub.calls[0][1]["env"]
    assert env["LC_ALL"] == "fr_FR.UTF-8" and env["FOO"] == "1"


def test_subprocess_interactive_inherits_terminal(sub, monkeypatch):
    monkeypatch.setenv("LC_ALL", "de_DE.UTF-8")
    res = SubprocessRunner().run(CommandSpec(["gpg", "--card-edit"], interactive=True))
    kw = sub.calls[0][1]
    assert "capture_output" not in kw and "input" not in kw
    assert kw["env"]["LC_ALL"] == "de_DE.UTF-8"
    assert res.stdout == "" and res.stderr == ""


def test_subprocess_redacts_argv_and_stderr(sub, caplog):
    sub.rc, sub.stderr = 1, "PIN 654321 rejected"
    with caplog.at_level(logging.DEBUG, logger="yubikey_linux.core.runner"):
        res = SubprocessRunner().run(CommandSpec(["ykman", "--pin", "654321"], secrets=["654321"]))
    assert res.argv == ("ykman", "--pin", "***")
    assert res.stderr == "PIN *** rejected"
    assert "654321" not in caplog.text
    assert sub.calls[0][0][-1] == "654321"  # the real process still gets the secret


def test_subprocess_check_raises_redacted(sub):
    sub.rc, sub.stderr = 3, "E" * 5000
    with pytest.raises(CommandError) as ei:
        SubprocessRunner().run(CommandSpec(["x", "s3cr3t"], secrets=["s3cr3t"], check=True))
    e = ei.value
    assert e.returncode == 3 and "s3cr3t" not in str(e) and len(e.stderr) == 2000
    assert e.argv == ["x", "***"]


def test_subprocess_timeout(sub):
    sub.exc = subprocess.TimeoutExpired(["x"], 5)
    with pytest.raises(CommandError) as ei:
        SubprocessRunner().run(CommandSpec(["x", "--pin", "111"], secrets=["111"], timeout=5))
    assert ei.value.returncode is None and "timed out after 5s" in str(ei.value)
    assert "111" not in str(ei.value) and ei.value.hint


def test_subprocess_oserror(sub):
    sub.exc = PermissionError("denied")
    with pytest.raises(CommandError) as ei:
        SubprocessRunner().run(CommandSpec(["x"]))
    assert "cannot execute" in str(ei.value)


def test_subprocess_which_adds_sbin(monkeypatch):
    seen = {}
    monkeypatch.setenv("PATH", "/usr/bin")
    monkeypatch.setattr(R.shutil, "which", lambda prog, path=None: seen.setdefault("path", path))
    SubprocessRunner(extra_path=["/opt/x"]).which("udevadm")
    assert seen["path"].split(":") == ["/usr/bin", "/opt/x", "/usr/sbin", "/sbin"]


def test_subprocess_which_no_duplicate_path(monkeypatch):
    seen = {}
    monkeypatch.setenv("PATH", "/usr/bin:/usr/sbin:/sbin")
    monkeypatch.setattr(R.shutil, "which", lambda prog, path=None: seen.setdefault("path", path))
    SubprocessRunner().which("x")
    assert seen["path"] == "/usr/bin:/usr/sbin:/sbin"
