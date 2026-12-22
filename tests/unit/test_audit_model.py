"""Tests for yubikey_linux.audit.model (scores, grades, domains, AuditEnv)."""

import pytest

from helpers_core import FakeFS
from yubikey_linux.audit.model import (DOMAINS, WEIGHTS, AuditEnv, AuditReport, Check, DomainScore, Finding,
                                       Severity, Status)
from yubikey_linux.core.runner import ScriptedRunner

H, M, L, C = Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.CRITICAL


def f(status, severity=M, domain="kernel", cid="x"):
    return Finding(cid, "t", domain, severity, status)


def test_weights():
    assert WEIGHTS == {L: 1, M: 2, H: 4, C: 8}


def test_enum_values():
    assert Status.NA.value == "n/a" and Status("error") is Status.ERROR and Severity("critical") is C


def test_finding_to_dict():
    d = Finding("a.b", "T", "keys", H, Status.FAIL, "ev", "fix", "pam").to_dict()
    assert d == {"id": "a.b", "title": "T", "domain": "keys", "severity": "high", "status": "fail",
                 "evidence": "ev", "remediation": "fix", "usage": "pam"}


@pytest.mark.parametrize("findings,score", [
    ([], None),
    ([f(Status.NA), f(Status.ERROR)], None),
    ([f(Status.PASS)], 100),
    ([f(Status.FAIL)], 0),
    ([f(Status.WARN)], 50),
    ([f(Status.PASS, H), f(Status.FAIL, L)], 80),       # 4 / 5
    ([f(Status.PASS, L), f(Status.FAIL, H)], 20),       # 1 / 5
    ([f(Status.WARN, C), f(Status.PASS, C)], 75),       # 12 / 16
    ([f(Status.PASS), f(Status.NA, C), f(Status.ERROR, C)], 100),
    ([f(Status.PASS, L), f(Status.FAIL, L), f(Status.FAIL, L)], 33),
    ([f(Status.PASS, L), f(Status.PASS, L), f(Status.FAIL, L)], 67),
])
def test_score(findings, score):
    assert AuditReport(findings).score == score


@pytest.mark.parametrize("passed,failed,grade", [
    (0, 0, "-"), (100, 0, "A"), (90, 10, "A"), (89, 11, "B"), (75, 25, "B"), (74, 26, "C"), (60, 40, "C"),
    (59, 41, "D"), (40, 60, "D"), (39, 61, "F"), (0, 1, "F"),
])
def test_grades(passed, failed, grade):
    findings = [f(Status.PASS, L)] * passed + [f(Status.FAIL, L)] * failed
    assert AuditReport(findings).grade == grade


def test_domains_order_and_counts():
    rep = AuditReport([f(Status.FAIL, domain="kernel"), f(Status.PASS, domain="keys"),
                       f(Status.WARN, domain="keys"), f(Status.NA, domain="remote"),
                       f(Status.PASS, domain="nonexistent")])
    ds = rep.domains()
    assert [d.domain for d in ds] == ["keys", "remote", "kernel"]
    assert ds[0] == DomainScore("keys", 75, 1, 1, 0)
    assert ds[1] == DomainScore("remote", None, 0, 0, 0)
    assert ds[2] == DomainScore("kernel", 0, 0, 0, 1)


def test_failed_sorted_by_severity_then_fail_first():
    items = [f(Status.WARN, L, cid="wl"), f(Status.FAIL, L, cid="fl"), f(Status.WARN, C, cid="wc"),
             f(Status.PASS, C, cid="pc"), f(Status.FAIL, H, cid="fh"), f(Status.NA, H, cid="na")]
    assert [x.check_id for x in AuditReport(items).failed()] == ["wc", "fh", "fl", "wl"]


def test_report_to_dict():
    rep = AuditReport([f(Status.PASS, domain="keys"), f(Status.FAIL, domain="keys")])
    d = rep.to_dict()
    assert d["score"] == 50 and d["grade"] == "D"
    assert d["domains"] == [{"domain": "keys", "title": DOMAINS["keys"], "score": 50, "pass": 1, "warn": 0,
                             "fail": 1}]
    assert len(d["findings"]) == 2


def test_domains_catalog():
    assert list(DOMAINS) == ["keys", "authentication", "remote", "platform", "kernel", "control", "maintenance"]


# ------------------------------------------------------------------ Check.run
class Fixed(Check):
    id, title, domain, severity, remediation, usage = "c", "T", "keys", H, "do it", "u"

    def __init__(self, result=None, exc=None):
        self.result, self.exc = result, exc

    def evaluate(self, env):
        if self.exc:
            raise self.exc
        return self.result


@pytest.mark.parametrize("status,has_remediation", [(Status.PASS, False), (Status.FAIL, True),
                                                    (Status.WARN, True), (Status.NA, False)])
def test_check_run_remediation(status, has_remediation):
    fd = Fixed((status, "ev")).run(AuditEnv(ScriptedRunner()))
    assert fd.status is status and fd.evidence == "ev" and fd.usage == "u"
    assert (fd.remediation == "do it") is has_remediation


def test_check_run_error():
    fd = Fixed(exc=KeyError("boom")).run(AuditEnv(ScriptedRunner()))
    assert fd.status is Status.ERROR and fd.evidence == "KeyError: 'boom'" and fd.remediation == ""


# ------------------------------------------------------------------ AuditEnv
def test_env_defaults():
    env = AuditEnv(ScriptedRunner())
    assert callable(env.exists) and env.user_home == "/root" and env.family == "debian" and env.unreadable == []


def test_env_safe_read_tracks_unreadable():
    fs = FakeFS({"/a": "x"}, unreadable=["/secret"], dirs=["/d"])
    env = AuditEnv(ScriptedRunner(), read=fs.read, exists=fs.exists)
    assert env.read("/a") == "x" and env.read("/missing") is None
    assert env.read("/secret") is None and env.read("/d") is None
    assert env.unreadable == ["/secret", "/d"]


def test_env_safe_read_other_errors_propagate():
    def bad(path):
        raise UnicodeError("x")
    with pytest.raises(UnicodeError):
        AuditEnv(ScriptedRunner(), read=bad).read("/x")


@pytest.mark.parametrize("raw,value", [("2\n", "2"), (" 1 ", "1"), (None, None)])
def test_env_sysctl(raw, value):
    fs = FakeFS({"/proc/sys/kernel/randomize_va_space": raw} if raw is not None else {})
    env = AuditEnv(ScriptedRunner(), read=fs.read)
    assert env.sysctl("kernel.randomize_va_space") == value


def test_env_sysctl_path_mapping():
    seen = []
    env = AuditEnv(ScriptedRunner(), read=lambda p: seen.append(p))
    env.sysctl("net.ipv4.conf.all.rp_filter")
    assert seen == ["/proc/sys/net/ipv4/conf/all/rp_filter"]


def test_env_cmd_and_status():
    r = ScriptedRunner().add(["ok"], "out").add(["ko"], "x", returncode=3)
    env = AuditEnv(r)
    assert env.cmd("ok") == "out" and env.cmd("ko") is None and env.cmd("absent") is None
    assert env.cmd_status("ok") == 0 and env.cmd_status("ko") == 3 and env.cmd_status("absent") is None
    assert r.commands() == [["ok"], ["ko"], ["ok"], ["ko"]]
    assert all(c.input_text == "" for c in r.calls)
