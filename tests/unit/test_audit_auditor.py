"""Tests for yubikey_linux.audit.auditor."""

import pytest

from helpers_core import FakeFS
from yubikey_linux.audit import checks as C
from yubikey_linux.audit.auditor import Auditor
from yubikey_linux.audit.model import DOMAINS, AuditEnv, Check, Severity, Status
from yubikey_linux.core.runner import ScriptedRunner


class Fixed(Check):
    def __init__(self, cid, domain, status, severity=Severity.MEDIUM):
        self.id, self.domain, self.status, self.severity, self.title = cid, domain, status, severity, cid

    def evaluate(self, env):
        return self.status, ""


def test_duplicate_ids_rejected():
    with pytest.raises(ValueError, match=r"duplicated check ids: \['a'\]"):
        Auditor([Fixed("a", "keys", Status.PASS), Fixed("b", "keys", Status.PASS), Fixed("a", "kernel", Status.FAIL)])


def test_empty_list_allowed():
    rep = Auditor([]).run(AuditEnv(ScriptedRunner()))
    assert rep.findings == [] and rep.score is None and rep.grade == "-"


def test_run_all_and_domain_filter():
    a = Auditor([Fixed("a", "keys", Status.PASS), Fixed("b", "kernel", Status.FAIL),
                 Fixed("c", "remote", Status.WARN)])
    env = AuditEnv(ScriptedRunner())
    assert [f.check_id for f in a.run(env).findings] == ["a", "b", "c"]
    assert [f.check_id for f in a.run(env, ["kernel", "remote"]).findings] == ["b", "c"]
    assert [f.check_id for f in a.run(env, []).findings] == ["a", "b", "c"]
    assert a.run(env, ["nothing"]).findings == []


def test_default_checks_unique_and_valid():
    a = Auditor()
    ids = [c.id for c in a.checks]
    assert len(ids) == len(set(ids)) and len(ids) >= 40
    for c in a.checks:
        assert c.id and c.title and c.domain in DOMAINS and isinstance(c.severity, Severity)
        assert c.remediation


def test_default_checks_cover_every_domain():
    assert {c.domain for c in C.default_checks()} == set(DOMAINS)


def test_full_audit_on_empty_host(monkeypatch):
    """Every default check runs without raising on a host where nothing is readable."""
    fs = FakeFS()
    monkeypatch.setattr(C, "glob", type("G", (), {"glob": staticmethod(fs.glob)}))
    env = AuditEnv(ScriptedRunner(), read=fs.read, exists=fs.exists, user_home="/home/u", user_name="u")
    rep = Auditor().run(env)
    assert len(rep.findings) == len(C.default_checks())
    assert not [f for f in rep.findings if f.status is Status.ERROR]
    assert rep.score is not None and rep.grade in "ABCDF"
