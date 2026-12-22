"""CLI rendering helpers (tables, colors, JSON) and the terminal wizard with scripted input."""

import io
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers_usages import FakeApp, device, english_translator, stream  # noqa: E402,F401

from yubikey_linux.cli import main as climain  # noqa: E402
from yubikey_linux.cli import render  # noqa: E402
from yubikey_linux.cli.wizard import TerminalWizard  # noqa: E402
from yubikey_linux.usages.base import OptionSpec, UsageRegistry  # noqa: E402
from yubikey_linux.usages.devsecops import PackageSigningUsage  # noqa: E402
from yubikey_linux.usages.fido2 import Fido2Usage  # noqa: E402
from yubikey_linux.usages.hardening import SysctlHardeningUsage  # noqa: E402
from yubikey_linux.usages.static_password import StaticPasswordUsage  # noqa: E402


# ================================================================ width / table
@pytest.mark.parametrize("text,w", [("", 0), ("abc", 3), ("日本語", 6), ("繁體中文", 8), ("한국어", 6), ("ａｂ", 4),
                                    ("é", 1), ("\033[32mok\033[0m", 2), ("\033[1;31m日\033[0m", 2), ("a日b", 4)])
def test_width(text, w):
    assert render.width(text) == w


def test_table_alignment_ascii():
    out = render.table(["A", "Bee"], [["xx", "y"], ["z", "wwww"]])
    assert out.splitlines() == ["A   Bee", "--  ----", "xx  y", "z   wwww"]


def test_table_alignment_cjk():
    out = render.table(["名前", "X"], [["日本語", "1"], ["ab", "2"]])
    lines = out.splitlines()
    assert lines[1] == "------  -"
    col2 = [render.width(l[: l.rfind(" ") + 1]) for l in (lines[0], lines[2], lines[3])]
    assert col2 == [8, 8, 8]       # second column starts at the same display column


def test_table_ansi_not_counted():
    out = render.table(["S", "N"], [["\033[32mok\033[0m", "1"], ["fail", "2"]])
    lines = out.splitlines()
    assert lines[2] == "\033[32mok\033[0m    1"
    assert lines[3] == "fail  2"


def test_table_truncates_long_cells():
    out = render.table(["H"], [["x" * 100]], max_col=10)
    assert out.splitlines()[2] == "x" * 9 + "…"


def test_table_none_and_numbers():
    out = render.table(["a", "b"], [[None, 3]])
    assert out.splitlines()[2] == "   3"


def test_table_no_rows_and_trailing_spaces_stripped():
    assert render.table(["Col", "Other"], []) == "Col  Other\n---  -----"
    assert all(not l.endswith(" ") for l in render.table(["a", "b"], [["x", ""]]).splitlines())


# ================================================================ colors / json
@pytest.mark.parametrize("key,code", [("pass", "32"), ("FAIL", "31"), ("warn", "33"), ("n/a", "90"),
                                      ("configured", "36"), ("missing_dependency", "33")])
def test_color_enabled(key, code):
    assert render.color("x", key, True) == f"\033[{code}mx\033[0m"


def test_color_disabled_or_unknown():
    assert render.color("x", "pass", False) == "x"
    assert render.color("x", "nonexistent", True) == "x"


class Tty(io.StringIO):
    def isatty(self):
        return True


def test_use_color_tty(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert render.use_color(Tty()) is True
    assert render.use_color(io.StringIO()) is False


@pytest.mark.parametrize("value", ["", "1", "0"])
def test_use_color_no_color(monkeypatch, value):
    monkeypatch.setenv("NO_COLOR", value)
    assert render.use_color(Tty()) is False


def test_cli_json_mode_disables_color(monkeypatch, tmp_path):
    monkeypatch.delenv("NO_COLOR", raising=False)
    app = FakeApp(tmp_path)
    assert climain.Cli(climain.build_parser().parse_args(["usages"]), app=app, out=Tty()).colors is True
    assert climain.Cli(climain.build_parser().parse_args(["--json", "usages"]), app=app, out=Tty()).colors is False
    monkeypatch.setenv("NO_COLOR", "1")
    assert climain.Cli(climain.build_parser().parse_args(["usages"]), app=app, out=Tty()).colors is False


def test_dump_json():
    text = render.dump_json({"name": "日本", "p": __import__("pathlib").Path("/x")})
    assert "日本" in text and json.loads(text) == {"name": "日本", "p": "/x"}
    assert text.startswith("{\n  ")


# ================================================================ wizard
def make(tmp_path, inputs=(), secrets=(), advanced=False, dry=False, devices=(), argv=("wizard",)):
    reg = UsageRegistry([StaticPasswordUsage(), PackageSigningUsage(), Fido2Usage(), SysctlHardeningUsage()])
    app = FakeApp(tmp_path, usages=reg, devices=devices, dry_run=dry)
    args = climain.build_parser().parse_args(list(argv))
    out = stream()
    it, sit = iter(inputs), iter(secrets)
    prompts = []

    def inp(p=""):
        prompts.append(p)
        return next(it)
    cli = climain.Cli(args, app=app, out=out, input_fn=inp, secret_fn=lambda p="": next(sit))
    return TerminalWizard(cli, advanced=advanced), app, out, prompts


@pytest.mark.parametrize("raw,expected", [("", "b"), ("1", "a"), ("3", "c"), ("c", "c"), ("9", "9"), ("0", "0"),
                                          (" 2 ", "b")])
def test_ask_choice(tmp_path, raw, expected):
    w, _, out, _ = make(tmp_path, [raw])
    o = OptionSpec("c", "choice", "Pick", "help text", "b", ("a", "b", "c"))
    assert w.ask_option(o, {}) == expected
    text = out.getvalue()
    assert "Pick -- help text" in text and "  *2. b" in text and "   1. a" in text


@pytest.mark.parametrize("raw,expected", [("", ["x"]), ("1,2", ["x", "y"]), ("2", ["y"]), ("y, 1", ["y", "x"])])
def test_ask_multichoice(tmp_path, raw, expected):
    w, _, out, _ = make(tmp_path, [raw])
    o = OptionSpec("m", "multichoice", "Many", default=["x"], choices=("x", "y"))
    assert w.ask_option(o, {}) == expected
    assert "*1. x" in out.getvalue() and "  2. y" in out.getvalue()


@pytest.mark.parametrize("default,raw,expected", [(True, "", True), (False, "", False), (False, "y", True),
                                                  (False, "Oui", True), (True, "n", False), (True, "maybe", False),
                                                  (False, "ja", True), (False, "si", True)])
def test_ask_bool(tmp_path, default, raw, expected):
    w, _, _, prompts = make(tmp_path, [raw])
    assert w.ask_option(OptionSpec("b", "bool", "B", default=default), {}) is expected
    assert prompts[0].startswith("[Y/n]" if default else "[y/N]")


@pytest.mark.parametrize("raw,expected", [("", "dflt"), ("value", "value"), ("  v  ", "v")])
def test_ask_str(tmp_path, raw, expected):
    w, _, _, prompts = make(tmp_path, [raw])
    assert w.ask_option(OptionSpec("s", "str", "S", default="dflt"), {}) == expected
    assert prompts[0] == "[dflt] > "


def test_ask_str_empty_default_prompt(tmp_path):
    w, _, _, prompts = make(tmp_path, [""])
    assert w.ask_option(OptionSpec("s", "str", "S", default=""), {}) == ""
    assert prompts[0] == "[] > "


@pytest.mark.parametrize("secret,expected", [("", None), ("hunter22", "hunter22")])
def test_ask_secret_uses_hidden_prompt(tmp_path, secret, expected):
    w, _, out, prompts = make(tmp_path, secrets=[secret])
    assert w.ask_option(OptionSpec("p", "secret", "PIN"), {}) == expected
    assert prompts == [] and "hunter22" not in out.getvalue()


def test_pick_usage(tmp_path):
    w, app, out, _ = make(tmp_path, ["2"])
    assert w.pick_usage(app.context()) == "package-signing"
    assert " 1. " in out.getvalue() and "[missing dependency]" in out.getvalue()


@pytest.mark.parametrize("raw,expected", [("", None), ("fido2", "fido2"), ("0", "0"), ("99", "99")])
def test_pick_usage_raw(tmp_path, raw, expected):
    w, app, _, _ = make(tmp_path, [raw])
    assert w.pick_usage(app.context()) == expected


def test_run_nothing_picked(tmp_path):
    w, _, _, _ = make(tmp_path, [""])
    assert w.run() == 1


def test_run_full_flow(tmp_path):
    # pick #2, continue despite missing gpg, key, formats=rpm, confirm apply
    w, app, out, _ = make(tmp_path, ["2", "y", "ABCD", "1", "y"])
    assert w.run() == 0
    plan = app.applied[0]
    assert plan.usage_id == "package-signing" and plan.options == {"key": "ABCD", "formats": ["rpm"]}
    text = out.getvalue()
    assert "== " in text and "Plan for 'package-signing'" in text and "tx0001" in text


def test_run_refuses_to_continue_with_missing_dependency(tmp_path):
    w, app, _, _ = make(tmp_path, ["n"])
    assert w.run("package-signing") == 1 and app.applied == []


def test_run_skips_advanced_options(tmp_path):
    # static-password: slot (choice), length (int); keyboard_layout is advanced
    w, app, _, prompts = make(tmp_path, ["y", "", "", "y"])
    assert w.run("static-password") == 0
    assert app.applied[0].options["keyboard_layout"] == "US"
    assert len(prompts) == 4


def test_run_advanced_asks_everything(tmp_path):
    w, app, _, prompts = make(tmp_path, ["y", "1", "20", "4", "y"], advanced=True)
    assert w.run("static-password") == 0
    assert app.applied[0].options == {"slot": "1", "length": 20, "keyboard_layout": "FR"}


def test_run_advanced_from_settings(tmp_path):
    w, app, _, _ = make(tmp_path)
    app.settings.advanced_mode = True
    assert TerminalWizard(w.cli).advanced is True


def test_run_plan_error_returns_exit_code(tmp_path):
    w, app, out, _ = make(tmp_path, ["y", "", "99"])
    assert w.run("static-password") == 2
    assert "length must be between 1 and 38" in out.getvalue() and app.applied == []


def test_run_declined_apply(tmp_path):
    w, app, out, _ = make(tmp_path, ["y", "", "", "n"])
    assert w.run("static-password") == 1 and app.applied == []


def test_run_no_device_shows_details(tmp_path):
    w, app, out, _ = make(tmp_path, ["", "y"])
    app._present = ["fido2-token"]
    assert w.run("fido2") == 0
    assert "plug a device offering: fido2" in out.getvalue()


def test_run_dry_run_skips_tests(tmp_path):
    w, app, out, _ = make(tmp_path, ["", "y"], dry=True, devices=[device(["fido2"])])
    app._present = ["fido2-token"]
    assert w.run("fido2") == 0
    assert "dry-run" in out.getvalue() and "FIDO2 PIN set" not in out.getvalue()


def test_run_executes_tests_after_apply(tmp_path):
    w, app, out, _ = make(tmp_path, ["", "y"], devices=[device(["fido2"])])
    app._present = ["fido2-token"]
    assert w.run("fido2") == 0
    assert "] FIDO2 PIN set unknown" in out.getvalue()


def test_run_resets_yes_flag(tmp_path):
    w, app, _, prompts = make(tmp_path, ["", "y"], devices=[device(["fido2"])])
    app._present = ["fido2-token"]
    w.cli.args.yes = True
    w.run("fido2")
    assert prompts[-1].endswith("[y/N] ")


def test_cmd_wizard_dispatch(tmp_path):
    w, app, _, _ = make(tmp_path, ["y", "", "", "y"], argv=("wizard", "static-password"))
    assert w.cli.run() == 0 and app.applied
