"""Tests for yubikey_linux.core.logsetup."""

import logging
import logging.handlers

import pytest

from yubikey_linux.core import logsetup
from yubikey_linux.core.logsetup import RedactingFilter, setup_logging


def _record(msg, *args):
    return logging.LogRecord("t", logging.INFO, __file__, 1, msg, args, None)


@pytest.mark.parametrize("msg,expected", [
    ("pin=123456", "pin=***"),
    ("PIN: 123456", "PIN: ***"),
    ("using --pin 123456 now", "using --pin *** now"),
    ("puk=12345678", "puk=***"),
    ("password = hunter2", "password = ***"),
    ("Passphrase:topsecret", "Passphrase:***"),
    ("secret=abc token=def", "secret=*** token=***"),
    ("management-key=010203", "management-key=***"),
    ("management_key: 0102", "management_key: ***"),
    ("Management key 0102", "Management key ***"),
    ("nothing sensitive here", "nothing sensitive here"),
])
def test_redacting_filter(msg, expected):
    rec = _record(msg)
    assert RedactingFilter().filter(rec) is True
    assert rec.getMessage() == expected


def test_redacting_filter_with_args():
    rec = _record("set %s=%s", "pin", "987654")
    RedactingFilter().filter(rec)
    assert rec.getMessage() == "set pin=***" and rec.args == ()


@pytest.fixture
def clean_root():
    root = logging.getLogger()
    saved, level = list(root.handlers), root.level
    yield root
    for h in list(root.handlers):
        h.close()
        root.removeHandler(h)
    for h in saved:
        root.addHandler(h)
    root.setLevel(level)


@pytest.mark.parametrize("verbosity,level", [(-1, logging.WARNING), (0, logging.WARNING), (1, logging.INFO),
                                             (2, logging.DEBUG), (5, logging.DEBUG)])
def test_setup_logging_levels(tmp_path, clean_root, verbosity, level):
    setup_logging(verbosity, tmp_path / "log" / "x.log")
    console = [h for h in clean_root.handlers if type(h) is logging.StreamHandler][0]
    files = [h for h in clean_root.handlers if isinstance(h, logging.handlers.RotatingFileHandler)]
    assert console.level == level and len(files) == 1 and files[0].level == logging.DEBUG
    assert clean_root.level == logging.DEBUG
    assert all(any(isinstance(f, RedactingFilter) for f in h.filters) for h in clean_root.handlers)


def test_setup_logging_redacts_file(tmp_path, clean_root):
    path = tmp_path / "app.log"
    setup_logging(0, path)
    logging.getLogger("x").debug("pin=246810 secret %s", "value")
    for h in clean_root.handlers:
        h.flush()
    text = path.read_text()
    assert "246810" not in text and "pin=***" in text


def test_setup_logging_replaces_handlers(tmp_path, clean_root):
    setup_logging(0, tmp_path / "a.log")
    setup_logging(0, tmp_path / "a.log")
    assert len(clean_root.handlers) == 2


def test_setup_logging_default_path_xdg(tmp_path, clean_root, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    setup_logging(0)
    assert (tmp_path / "state" / "yubikey-linux").is_dir()
    fh = [h for h in clean_root.handlers if isinstance(h, logging.handlers.RotatingFileHandler)][0]
    assert fh.baseFilename == str(tmp_path / "state" / "yubikey-linux" / "yubikey-linux.log")


def test_setup_logging_unwritable_falls_back(tmp_path, clean_root):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    setup_logging(0, blocker / "sub" / "x.log")  # parent is a regular file -> OSError
    assert len(clean_root.handlers) == 1
