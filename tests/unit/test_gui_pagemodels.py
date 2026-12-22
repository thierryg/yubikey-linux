"""Qt-free view models of the guided GUI: navigation, help, overview, wizards, catalogue, audit, history."""

import json
import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers_usages import ctx, deps as mkdeps, device, english_translator  # noqa: E402,F401

from yubikey_linux.audit.model import AuditReport, Finding, Severity, Status  # noqa: E402
from yubikey_linux.core.capability import Capability, CapabilityState  # noqa: E402
from yubikey_linux.core.transaction import CommandChange, FileContentChange, Plan  # noqa: E402
from yubikey_linux.devices.knowledge import KnowledgeBase  # noqa: E402
from yubikey_linux.devices.model import ProviderReport, UsbDevice, UsbInterface  # noqa: E402
from yubikey_linux.gui import helpcontent, navigation as nav, pagemodels as pm  # noqa: E402
from yubikey_linux.i18n import LANGUAGES, Translator, _  # noqa: E402
from yubikey_linux.usages.base import CheckResult, OptionSpec  # noqa: E402
from yubikey_linux.usages.pam import PamUsage  # noqa: E402
from yubikey_linux.usages.registry import default_usages  # noqa: E402
from yubikey_linux.usages.ssh import SshUsage  # noqa: E402

pytestmark = pytest.mark.usefixtures("english_translator")
USAGES = {u.id: u for u in default_usages().all()}


# ================================================================ navigation
@pytest.mark.parametrize("name,expected", [
    ("overview", "overview"), ("dashboard", "overview"), ("devices", "keys"), ("usages", "add-usage"),
    ("health", "system"), ("journal", "history"), ("settings", "settings"), ("Add_Key", "add-key"),
    ("new-device", "new-device"), ("nope", None), ("", None), (None, None)])
def test_resolve_page(name, expected):
    assert nav.resolve_page(name) == expected


def test_page_texts_exist_in_every_language():
    en = Translator("en").catalog("en")
    for p in nav.PAGES:
        for k in (f"nav.{p.id}", f"nav.{p.id}.sub", f"page.{p.id}.purpose", f"page.{p.id}.step1", f"help.{p.id}.what"):
            assert k in en, k
        h = nav.page_header(p.id)
        assert h.title and h.purpose and len(h.steps) >= 3
    for code in LANGUAGES:
        cat = Translator(code).catalog(code)
        assert all(f"nav.{p.id}" in cat for p in nav.PAGES), code
    assert nav.page_spec("keys").fallback == "keys"
    with pytest.raises(KeyError):
        nav.page_spec("nope")
    assert "new-device" not in [p.id for p in nav.sidebar_pages()]


def test_bundled_icons_exist():
    from yubikey_linux.data import DATA_DIR
    for p in nav.PAGES:
        assert (DATA_DIR / "icons" / f"{p.fallback}.svg").is_file(), p.id


def test_numbered_stops_at_first_gap():
    assert nav.numbered("page.overview.step") == [_(f"page.overview.step{i}") for i in range(1, 5)]
    assert nav.numbered("nothing.here.") == []


# ================================================================ help
def test_help_html_sections_and_fallback():
    h = helpcontent.help_html("usage.review")
    assert "What is this?" in h and "Why it matters" in h and "docs/user-guide/README.md" in h
    assert helpcontent.help_html("add-key.unknown-step") == helpcontent.help_html("add-key")
    assert "Risks and precautions" in helpcontent.help_html("usage.apply")


def test_glossary_faq_start():
    g = helpcontent.glossary_html()
    assert "PKCS#11" in g and g.count("<dt>") == len(helpcontent.GLOSSARY) and "gloss." not in g
    f = helpcontent.faq_html()
    assert f.count("<p><b>") == helpcontent.FAQ_COUNT and "faq." not in f
    assert helpcontent.getting_started_html().count("<li>") == 5


# ================================================================ badges
def test_capability_badges_order_symbols_and_tooltips():
    d = device(["fido2", "piv"], unavailable=["openpgp"])
    d.capabilities.set(Capability("eddsa", CapabilityState.REQUIRES_FIRMWARE, "kb", "needs 5.7"))
    bs = pm.capability_badges(d)
    assert [b.state for b in bs] == ["available", "available", "unavailable", "requires_firmware"]
    assert bs[0].label == "\u2714 FIDO2" and bs[2].symbol == "\u26a0"
    assert "needs 5.7" in bs[3].tooltip and "newer" in bs[3].tooltip


def test_status_badge_and_legend():
    assert pm.status_badge("fail").symbol == "\u2716"
    assert pm.status_badge("weird").color == "#757575"
    assert len(pm.capability_explanations()) == len(pm.CAP_STATE_STYLE)
    assert pm.cap_label("zzz") == "zzz"


@pytest.mark.parametrize("path,out", [("/home/a/.config/x", "~/.config/x"), ("/home/a", "~"),
                                      ("/home/ab/x", "/home/ab/x"), ("/etc/x", "/etc/x")])
def test_display_path(path, out):
    assert pm.display_path(path, "/home/a") == out
    assert pm.display_path("/x", "/") == "/x"


@pytest.mark.parametrize("raw,out", [("2026-12-20T14:03:11", "2026-12-20 14:03"), ("", "-"), ("x", "x")])
def test_fmt_time(raw, out):
    assert pm.fmt_time(raw) == out


# ================================================================ readiness
def _health(missing=(), required=(), udev_ok=True, services=None):
    rep = mkdeps("gpg", missing=list(missing))
    for s in rep.statuses:
        if s.dependency.id in required:
            object.__setattr__(s.dependency, "required", True)
    return SimpleNamespace(deps=rep, udev=SimpleNamespace(ok=udev_ok),
                           services=services if services is not None else [{"name": "pcscd.socket", "active": True}])


def test_readiness_items_all_ok():
    items = pm.readiness_items(_health(), True, True)
    assert [i.id for i in items] == ["deps", "udev", "pcscd", "autostart", "api"]
    assert all(i.ok for i in items) and pm.issue_count(items) == 0
    assert items[0].badge.text == "OK"


def test_readiness_items_problems():
    items = {i.id: i for i in pm.readiness_items(_health(missing=["pcscd"], required=["pcscd"], udev_ok=False,
                                                         services=[{"name": "pcscd", "active": False}]),
                                                 False, False)}
    assert not items["deps"].ok and items["deps"].action == "deps" and "pcscd" in items["deps"].detail
    assert items["udev"].action == "udev" and "udev install" in items["udev"].command
    assert items["pcscd"].action == "pcscd"
    assert items["autostart"].optional and items["autostart"].action == "page:settings"
    assert items["autostart"].state == "warn" and items["udev"].state == "fail"
    assert pm.issue_count(items.values()) == 3


def test_readiness_without_pcscd_service():
    items = {i.id: i for i in pm.readiness_items(_health(services=[]), True, True)}
    assert not items["pcscd"].ok and items["pcscd"].optional


# ================================================================ overview
def _f(title, status, sev=Severity.MEDIUM, usage=None, domain="authentication"):
    return Finding(title, title, domain, sev, status, "ev", "do it", usage)


def test_top_actions_by_severity():
    rep = AuditReport([_f("a", Status.WARN, Severity.CRITICAL), _f("b", Status.FAIL, Severity.LOW),
                       _f("c", Status.FAIL, Severity.CRITICAL, "pam"), _f("d", Status.PASS, Severity.CRITICAL),
                       _f("e", Status.FAIL, Severity.HIGH)])
    acts = pm.top_actions(rep)
    assert [a.title for a in acts] == ["c", "a", "e"] and acts[0].usage == "pam"


def test_configured_items_group_and_order(tmp_path):
    c = ctx(tmp_path, devices=[device(["fido2", "fido_u2f"])])
    entries = [
        {"id": "t1", "usage": "pam", "time": "2026-12-01T10:00:00", "changes": [{"type": "file", "path": "/etc/x"}]},
        {"id": "t2", "usage": "pam", "time": "2026-12-03T10:00:00",
         "changes": [{"type": "block", "path": "/etc/pam.d/sudo", "requires_root": True}]},
        {"id": "t3", "usage": "sysctl-hardening", "time": "2026-12-02T09:00:00", "changes": []},
        {"id": "t4", "usage": "ssh", "time": "2026-12-04T09:00:00", "reverted": "2026-12-05T00:00:00"},
        {"id": "t5", "usage": "ghost", "time": "2026-11-01T09:00:00", "revert_errors": ["x"]},
    ]
    items = pm.configured_items(entries, USAGES, c)
    assert [i.usage_id for i in items] == ["pam", "sysctl-hardening", "ghost"]
    pam = items[0]
    assert pam.count == 2 and pam.date == "2026-12-03 10:00" and pam.tx_ids == ["t1", "t2"]
    assert pam.devices == "Yubico YubiKey 5 NFC" and pam.category == "login"
    assert pam.changes == ["Wrote /etc/x", "Edited a managed block in /etc/pam.d/sudo [root]"]
    assert pam.test_cmd == "yubikey-linux usage test pam"
    assert items[1].devices == "no key needed"
    assert items[2].title == "ghost" and items[2].revert_failed and items[2].devices == "-"


def test_configured_items_no_compatible_key_and_explicit_device(tmp_path):
    items = pm.configured_items([{"id": "t", "usage": "pam", "time": "2026"}], USAGES, ctx(tmp_path))
    assert items[0].devices == "no compatible key connected now"
    items = pm.configured_items([{"id": "t", "usage": "pam", "time": "2026", "device": "K1"}], USAGES, ctx(tmp_path))
    assert items[0].devices == "K1"


@pytest.mark.parametrize("rec,text", [
    ({"type": "command", "argv": ["git", "config"], "requires_root": False}, "Ran: git config"),
    ({"type": "capture", "argv": ["a"]}, "Ran: a"),
    ({"type": "zzz"}, "zzz"), ({}, "?"), ({"description": "d"}, "d")])
def test_describe_record(rec, text):
    assert pm.describe_record(rec) == text


def test_overview_model_build(tmp_path):
    c = ctx(tmp_path)
    unknown = device(["fido_u2f"], vid="3c3c", pid="0001", model="ACME", serial="")
    unknown.known_id, unknown.confidence = None, "class"
    known = device(["fido2"])
    known.known_id, known.confidence = "yk", "vidpid"
    rep = AuditReport([_f("a", Status.FAIL, Severity.HIGH, "pam")])
    m = pm.OverviewModel.build([known, unknown], USAGES, [], _health(udev_ok=False), rep, c, False, False)
    assert len(m.keys) == 2 and m.unrecognized == 1 and m.keys[0].recognized
    assert "serial 12345678" in m.keys[0].subtitle and "1050:0407" in m.keys[0].subtitle
    assert m.issues == 2 and m.score == rep.score and m.actions[0].usage == "pam"
    assert m.configured == [] and "No usage" in m.configured_empty_text() and "No security key" in m.keys_empty_text()
    empty = pm.OverviewModel.build([], USAGES, [], None, None, c)
    assert empty.score is None and empty.grade == "-" and empty.readiness == [] and empty.issues == 0


def test_key_cards_skip_non_security_and_show_advisories():
    d = device(["fido2"], reports=[ProviderReport("ykman", properties={"advisories": [{"id": "YSA", "title": "t"}]})])
    other = device([], category="unknown")
    cards = pm.key_cards([d, other])
    assert len(cards) == 1 and cards[0].warnings == ["YSA: t"]


# ================================================================ add a key
def test_add_key_model_select_and_texts():
    a, b = device(["fido2"], serial="A"), device(["piv"], serial="B")
    tpm = device(["tpm2"], usb=False)
    m = pm.AddKeyModel()
    assert m.select([tpm]) is None and m.device_id is None
    assert "Waiting" in pm.AddKeyModel.detection_text([])
    assert "2 key(s)" in pm.AddKeyModel.detection_text([a, b, tpm])
    assert m.select([a, b]).serial == "A"
    m.device_id = b.id
    assert m.select([a, b]).serial == "B"
    assert m.select([a]).serial == "A"
    assert len(pm.AddKeyModel.troubleshooting()) == 5
    a.confidence = "class"
    assert "interfaces" in pm.AddKeyModel.identify_text(a)
    assert pm.AddKeyModel.identify_text(None) == "No key selected."


def _usb(ifaces, vid="1050", pid="0407"):
    return UsbDevice("1-1", 1, 2, vid, pid, "Y", "K", "", "", "", 0, tuple(ifaces))


def test_add_key_interfaces_translated():
    d = device(["fido2"])
    d.usb = _usb([UsbInterface(0, 3, 0, 0, hid_fido=True), UsbInterface(1, 0x0B, 0, 0), UsbInterface(2, 0xE0, 0, 0)])
    assert pm.AddKeyModel.interfaces(d) == ["FIDO HID", "Smart card (CCID)", "class_e0"]
    assert pm.AddKeyModel.interfaces(device(["tpm2"], usb=False)) == []


def test_add_key_support_items():
    d = device(["piv", "fido2"])
    d.usb = _usb([UsbInterface(0, 0x0B, 0, 0)])
    h = _health(missing=["ykman"], services=[{"name": "pcscd", "active": False}])
    items = {i.id: i for i in pm.AddKeyModel.support_items(d, h)}
    assert not items["dep:ykman"].ok and items["dep:ykman"].action == "deps:ykman"
    assert "PIV" in items["dep:ykman"].label
    assert items["udev"].ok and not items["pcscd"].ok
    assert pm.AddKeyModel.support_items(None, h) == [] and pm.AddKeyModel.support_items(d, None) == []


def test_add_key_suggestions(tmp_path):
    d = device(["fido2", "fido_u2f"])
    c = ctx(tmp_path, devices=[d], present=["fido2-token", "pam_u2f", "pamu2fcfg", "ssh-keygen", "git"])
    s = pm.AddKeyModel.suggestions(d, default_usages().all(), c)
    ids = [x.id for x in s]
    assert ids[:2] == ["fido2", "pam"] and "openpgp" not in ids and "sysctl-hardening" not in ids
    assert s[0].state == "ready" and not any(x.preselected for x in s)      # opt-in
    assert pm.AddKeyModel.suggestions(None, [], c) == []


# ================================================================ new device
def _choice(**kw):
    base = dict(vid="1209", pid="0001", product="arduino-hsm Portenta H7 SE050 FIDO+CCID",
                manufacturer="arduino-hsm", interfaces=["fido", "otp", "ccid"], known_id=None)
    base.update(kw)
    return pm.UsbChoice(**base)


def test_slugify():
    assert pm.slugify("ACME  Key 2!") == "acme-key-2"
    assert pm.slugify("") == "my-device" and len(pm.slugify("x" * 99)) <= 48


def test_usb_choices_order_and_hubs():
    kb = KnowledgeBase.load()
    usbs = [UsbDevice("1", 1, 1, "1d6b", "0002", "Linux", "root hub", device_class=9),
            UsbDevice("2", 1, 2, "046d", "c52b", "Logitech", "Receiver", interfaces=(UsbInterface(0, 3, 0, 0),)),
            UsbDevice("3", 1, 3, "1050", "0407", "Yubico", "YubiKey", interfaces=(UsbInterface(0, 0x0B, 0, 0),)),
            UsbDevice("4", 1, 4, "abcd", "0001", "", "Thing", interfaces=(UsbInterface(0, 2, 0, 0),)),
            UsbDevice("5", 1, 5, "3c3c", "0001", "ACME", "Tok", interfaces=(UsbInterface(0, 3, 0, 0, hid_fido=True),))]
    cs = pm.NewDeviceModel.usb_choices(usbs, kb)
    assert [c.vid for c in cs] == ["3c3c", "046d", "abcd", "1050"]
    assert cs[-1].known_id == "yubikey-4-5-all" and cs[0].label == "3c3c:0001  ACME Tok  (fido)"
    assert pm.UsbChoice("a", "b", "", "", [], None).label == "a:b  ?"


def test_new_device_pick_entry_and_validation():
    kb = KnowledgeBase.load()
    m = pm.NewDeviceModel()
    m.pick(_choice(), kb)
    assert m.id.startswith("arduino-hsm-arduino-hsm-portenta") and len(m.id) <= 48
    assert m.category == "security_key" and m.protocols == ["fido2", "u2f", "otp", "piv", "openpgp"]
    m.id, m.match_product, m.notes = "my-hsm", True, "rev B"
    e = m.to_entry()
    assert e["match"]["vid"] == "1209" and e["match"]["product_regex"].startswith("(?i)arduino")
    assert e["capabilities"] == ["fido2", "fido_u2f", "openpgp", "piv", "otp_yubico", "challenge_response"]
    assert e["notes"].startswith("rev B") and m.errors(kb.categories) == []
    assert json.loads(m.to_json())["id"] == "my-hsm"
    pv = m.udev_preview()
    assert pv.startswith("# arduino-hsm") and 'ATTRS{idVendor}=="1209", ATTRS{idProduct}=="0001"' in pv
    assert any("arduino-hsm" in w for w in m.warnings(kb))          # USB ID already known
    m.id = "Bad id"
    assert any("invalid id" in err for err in m.errors(kb.categories))


def test_new_device_categories_and_warnings():
    kb = KnowledgeBase.load()
    m = pm.NewDeviceModel()
    m.pick(_choice(interfaces=["fido"], manufacturer="", vid="3c3c", product=""), kb)
    assert m.category == "authentication_device" and m.vendor == "vendor 3c3c" and m.model == "3c3c:0001"
    m.pick(_choice(interfaces=["ccid"]), kb)
    assert m.category == "smartcard_reader"
    m.pick(_choice(interfaces=["vendor"]), kb)
    assert m.category == "hsm" and m.protocols == []
    m.id = "yubihsm2"
    ws = m.warnings(kb)
    assert any("built-in" in w for w in ws) and any("No protocol" in w for w in ws)
    m.vendor, m.model = "", ""
    assert "idVendor" in m.udev_preview()


# ================================================================ catalogue
def test_usage_category_covers_every_usage():
    for uid in USAGES:
        assert pm.usage_category(uid) != "other" or uid == "openpgp", uid
    assert pm.usage_category("nope") == "other"


def test_catalog_groups_search_and_compat(tmp_path):
    yk = device(["fido2", "fido_u2f"])
    c = ctx(tmp_path, devices=[yk], present=["pam_u2f", "pamu2fcfg", "visudo"])
    groups = pm.catalog(default_usages().all(), c)
    cats = [g[0] for g in groups]
    assert cats[:3] == ["login", "ssh", "git"] and cats[-1] == "other"
    by = {g[0]: g[2] for g in groups}
    assert by["login"][0].id == "pam" and by["login"][0].state == "ready" and by["login"][0].compat[0].state == "pass"
    assert "Tools: pam_u2f, pamu2fcfg" in by["login"][0].requirements
    sysctl = [x for x in by["hardening"] if x.id == "sysctl-hardening"][0]
    assert sysctl.compat == [] and sysctl.requirements == "No special requirement."
    only = pm.catalog(default_usages().all(), c, "  SUDO ")
    assert {card.id for _c, _t, cards in only for card in cards} >= {"sudo-hardening", "pam"}
    assert pm.catalog(default_usages().all(), c, "zzzz-nothing") == []
    oath = [x for x in by["login"] if x.id == "oath"][0]
    assert oath.compat[0].state == "n/a" and oath.can_start


def test_short_name():
    d = device(["fido2"], model="A very very long model name for a key")
    assert len(pm.short_name(d)) <= 24 and pm.short_name(d).endswith("\u2026")
    assert pm.short_name(device(["fido2"])) == "YubiKey 5 NFC"


# ================================================================ usage wizard
def test_prerequisites(tmp_path):
    c = ctx(tmp_path, present=["pam_u2f"], missing=["pamu2fcfg"])
    items = {i.id: i for i in pm.prerequisites(PamUsage(), c)}
    assert items["distro"].ok and items["dep:pam_u2f"].ok
    assert not items["dep:pamu2fcfg"].ok and items["dep:pamu2fcfg"].action == "deps:pamu2fcfg"
    assert not items["key"].ok and items["key"].action == "plug"
    c2 = ctx(tmp_path, devices=[device(["fido2"])], present=["pam_u2f", "pamu2fcfg"])
    assert all(i.ok for i in pm.prerequisites(PamUsage(), c2))
    u = PamUsage()
    u.families = ("gentoo",)
    assert not pm.prerequisites(u, c2)[0].ok


def test_usage_risk():
    assert "root shell" in pm.usage_risk(PamUsage())
    assert pm.usage_risk(SshUsage()).startswith("Changes SSH")


@pytest.mark.parametrize("spec,value,msg", [
    (OptionSpec("a", "str", "A", required=True), "", "This field is required."),
    (OptionSpec("a", "str", "A"), "", ""),
    (OptionSpec("a", "int", "A"), "x", "Invalid value"),
    (OptionSpec("a", "choice", "A", choices=("x", "y")), "z", "Invalid value"),
    (OptionSpec("a", "choice", "A", choices=("x", "y")), "y", ""),
    (OptionSpec("a", "bool", "A", required=True), None, ""),
    (OptionSpec("a", "secret", "A", required=True, depends_on={"m": "x"}), "", ""),
])
def test_option_problem(spec, value, msg):
    out = pm.option_problem(spec, value, {"m": "other"})
    assert out.startswith(msg) if msg else out == ""


def test_option_problems():
    specs = [OptionSpec("a", "str", "A", required=True), OptionSpec("b", "int", "B")]
    assert pm.option_problems(specs, {"a": "", "b": "3"}) == {"a": "This field is required."}


def test_plan_review(tmp_path):
    p = Plan("pam", "summary", [FileContentChange(str(tmp_path / "f"), "new\n", requires_root=True),
                                CommandChange(["echo", "x"], description="say", interactive=True)],
             manual_steps=["m"], warnings=["w"])
    r = pm.PlanReview.from_plan(p)
    assert r.files[0][0] == str(tmp_path / "f") and "+new" in r.files[0][1]
    assert r.commands == ["say: echo x"] and r.root and r.interactive and not r.empty
    assert r.manual_steps == ["m"] and r.warnings == ["w"]
    assert "terminal" in r.execution_note()
    assert "directly" in pm.PlanReview.from_plan(Plan("x", "s", [CommandChange(["true"])])).execution_note()
    assert "nothing" in pm.PlanReview.from_plan(Plan("x", "s")).execution_note()
    rr = pm.PlanReview.from_plan(Plan("x", "s", [CommandChange(["id"], requires_root=True)]))
    assert rr.commands == ["run id [root]"]


def test_plan_review_preview_error():
    class Bad(FileContentChange):
        def preview(self):
            raise OSError("boom")
    r = pm.PlanReview.from_plan(Plan("x", "s", [Bad("/nope", "")]))
    assert r.files == [("/nope", "write /nope")]


def test_result_lines():
    out = pm.result_lines([CheckResult("a", True), CheckResult("b", False, "why"), CheckResult("c", True, skipped=True)])
    assert [b.state for b, _t in out] == ["pass", "fail", "n/a"] and out[1][1] == "b why"


# ================================================================ audit / history
def test_audit_groups():
    rep = AuditReport([_f("p", Status.PASS, domain="keys"), _f("w", Status.WARN, Severity.LOW, domain="keys"),
                       _f("c", Status.FAIL, Severity.CRITICAL, "pam"), _f("l", Status.FAIL, Severity.LOW),
                       _f("n", Status.NA, domain="kernel")])
    gs = {g.key: g for g in pm.audit_groups(rep)}
    assert [r.title for r in gs["authentication"].rows] == ["c", "l"]
    assert [r.title for r in gs["keys"].rows] == ["w", "p"] and gs["keys"].failed == 1
    assert gs["authentication"].rows[0].severity_label == "critical"
    only = {g.key: g for g in pm.audit_groups(rep, failed_only=True)}
    assert "kernel" not in only and [r.title for r in only["keys"].rows] == ["w"]


def test_score_history(tmp_path):
    h = pm.ScoreHistory(tmp_path / "s" / "h.json")
    assert h.load() == [] and h.record(None, "-") == []
    h.record(50, "D", "2026-12-01T10:00:00")
    h.record(50, "D", "2026-12-01T10:00:30")
    hist = h.record(70, "C", "2026-12-02T10:00:00")
    assert [e["score"] for e in hist] == [50, 70]
    assert pm.ScoreHistory.trend(hist) == "History: 50 -> 70 (+20) over 2 checks"
    assert pm.ScoreHistory.trend(hist[:1]) == ""
    assert oct((tmp_path / "s" / "h.json").stat().st_mode & 0o777) == "0o600"
    for i in range(80):
        hist = h.record(i, "x", f"2027-01-01T{i // 60:02d}:{i % 60:02d}:00")
    assert len(hist) == pm.ScoreHistory.LIMIT
    (tmp_path / "s" / "h.json").write_text("{bad")
    assert h.load() == []
    (tmp_path / "s" / "h.json").write_text('{"a": 1}')
    assert h.load() == []


def test_history_rows():
    entries = [{"id": "1", "usage": "pam", "time": "2026-12-01T10:00:00", "changes": [{"type": "file", "path": "/x"}]},
               {"id": "2", "usage": "ssh", "time": "2026-12-02T10:00:00", "reverted": "2026-12-03T08:00:00"},
               {"id": "3", "usage": "zz", "time": "2026-12-04T10:00:00", "revert_errors": ["e"]}]
    rows = pm.history_rows(entries, USAGES)
    assert [r.id for r in rows] == ["3", "2", "1"]
    assert rows[0].status == "fail" and rows[0].title == "zz"
    assert rows[1].status == "n/a" and "2026-12-03 08:00" in rows[1].badge.text
    assert rows[2].status == "pass" and rows[2].changes == ["Wrote /x"]
    assert rows[2].sentence.startswith('2026-12-01 10:00: "') and rows[2].sentence.endswith("(1 change)")


# ================================================================ i18n of the new keys
def test_new_gui_keys_translated_everywhere():
    en = Translator("en").catalog("en")
    gui_keys = [k for k in en if k.split(".")[0] in ("nav", "page", "help", "overview", "addkey", "newdev",
                                                     "catalog", "wizard", "review", "installed", "history")]
    assert len(gui_keys) > 300
    for code in LANGUAGES:
        if code == "en":
            continue
        cat = Translator(code).catalog(code)
        same = [k for k in gui_keys if cat.get(k) == en[k] and len(en[k]) > 25]
        assert not same, (code, same[:5])


# ================================================================ review fixes (round 2)
@pytest.mark.parametrize("vendor,model,out", [
    ("ACME", "ACME FIDO Token", "ACME FIDO Token"), ("Yubico", "YubiKey 5 NFC", "Yubico YubiKey 5 NFC"),
    ("acme", "ACME", "ACME"), ("", "X", "X"), ("V", "", "V"), (None, None, ""), ("ACME", "ACMEKey", "ACME ACMEKey")])
def test_device_name(vendor, model, out):
    assert pm.device_name(vendor, model) == out


def test_configured_items_do_not_repeat_vendor(tmp_path):
    d = device(["fido2", "fido_u2f"], vendor="ACME", model="ACME FIDO Token")
    items = pm.configured_items([{"id": "t", "usage": "pam", "time": "2026"}], USAGES, ctx(tmp_path, devices=[d]))
    assert items[0].devices == "ACME FIDO Token"


@pytest.mark.parametrize("width,minc,maxc,allowed,out", [
    (790, 215, 4, (4, 2, 1), 2), (1000, 215, 4, (4, 2, 1), 4), (300, 215, 4, (4, 2, 1), 1),
    (650, 215, 4, (4, 2, 1), 2), (790, 290, 4, None, 2), (1070, 290, 4, None, 3), (2000, 290, 4, None, 4),
    (0, 290, 4, None, 1), (-5, 100, 3, None, 1)])
def test_grid_columns(width, minc, maxc, allowed, out):
    assert pm.grid_columns(width, minc, maxc, 10, allowed) == out


def _iface(cls, sub=0, proto=0, fido=False):
    return UsbInterface(0, cls, sub, proto, hid_fido=fido)


def test_input_kinds():
    assert pm.input_kinds([_iface(3, 1, 1), _iface(3, 1, 2), _iface(3, 1, 1)]) == ["keyboard", "mouse"]
    assert pm.input_kinds([_iface(3, 1, 1, fido=True), _iface(3, 0, 0), _iface(0x0B)]) == []


def _model(interfaces, inputs=()):
    m = pm.NewDeviceModel()
    m.pick(_choice(vid="3c3c", pid="0002", interfaces=list(interfaces), input_kinds=list(inputs)), KnowledgeBase.load())
    return m


def test_keyboard_receiver_is_risky_and_gets_no_rule_without_confirmation():
    m = _model(["hid", "otp"], ["keyboard", "mouse"])
    risk = m.input_risk()
    assert len(risk) == 3 and "keyboard" in risk[0] and "mouse" in risk[1] and "FIDO" in risk[2]
    assert m.needs_confirmation() and m.udev_access() == "none"
    assert m.to_entry()["udev_access"] == "none"
    assert "uaccess" not in m.udev_preview() and "no device rule" in m.udev_preview()
    m.allow_raw_hid = True
    assert m.udev_access() == "hidraw" and 'SUBSYSTEM=="hidraw"' in m.udev_preview()
    m.pick(_choice(interfaces=["fido"]), KnowledgeBase.load())        # a new pick resets the confirmation
    assert m.allow_raw_hid is False


@pytest.mark.parametrize("interfaces,inputs,access,risky", [
    (["fido", "ccid"], [], "none", False),          # generic FIDO rule + pcscd: no device rule
    (["fido", "hid"], [], "hidraw", False),         # vendor HID page on a FIDO device: safe
    (["vendor"], [], "usb_device", False),          # vendor-class HSM
    (["fido", "otp", "ccid"], ["keyboard"], "none", True),   # OTP keyboard: confirmation needed
    (["mass_storage"], [], "none", True),           # not a security device, nothing to open
])
def test_udev_access_classification(interfaces, inputs, access, risky):
    m = _model(interfaces, inputs)
    assert m.udev_access() == access and bool(m.input_risk()) == risky
    assert m.errors(KnowledgeBase.load().categories) == []


def test_render_rules_honours_udev_access():
    from yubikey_linux.system.udev import render_rules
    base = {"vendor": "V", "category": "security_key", "match": {"vid": "abcd", "pid": "0001"}}
    out = render_rules({"devices": [dict(base, id="a", model="A", udev_access="none"),
                                    dict(base, id="b", model="B", match={"vid": "abcd", "pid": "0002"},
                                         udev_access="usb_device"),
                                    dict(base, id="c", model="C", match={"vid": "abcd", "pid": "0003"})]})
    a, b, c = out.split("# V A")[1], out.split("# V B")[1], out.split("# V C")[1]
    assert a.split("\n")[1].startswith("#   no device rule")
    assert b.split("\n")[1].startswith('SUBSYSTEM=="usb"') and 'idProduct}=="0002", TAG' in b.split("\n")[1]
    assert c.split("\n")[1].startswith('SUBSYSTEM=="hidraw"')


def test_validate_entry_udev_access():
    from yubikey_linux.devices.knowledge import validate_entry
    e = {"id": "x", "vendor": "V", "model": "M", "category": "security_key", "match": {"vid": "abcd"}}
    assert validate_entry(dict(e, udev_access="none")) == []
    assert any("udev_access" in p for p in validate_entry(dict(e, udev_access="all")))


def test_doc_links(tmp_path):
    (tmp_path / "docs" / "user-guide").mkdir(parents=True)
    (tmp_path / "docs" / "user-guide" / "README.md").write_text("x")
    assert helpcontent.resolve_doc("docs/user-guide/README.md", [tmp_path / "nope", tmp_path]) == \
        tmp_path / "docs" / "user-guide" / "README.md"
    assert helpcontent.resolve_doc("docs/missing.md", [tmp_path]) is None
    h = helpcontent.doc_links_html([tmp_path])
    assert f"href='{(tmp_path / 'docs/user-guide/README.md').as_uri()}'" in h
    assert h.count("<a ") == 1 and h.count("not installed on this computer") == 2
    # the source checkout ships the user guide and the handbook
    assert helpcontent.resolve_doc("docs/user-guide/README.md") is not None


def test_usb_choices_put_keyboards_after_security_devices():
    kb = KnowledgeBase.load()
    usbs = [UsbDevice("1", 1, 2, "046d", "c52b", "Logitech", "Receiver",
                      interfaces=(UsbInterface(0, 3, 1, 1), UsbInterface(1, 3, 1, 2))),
            UsbDevice("2", 1, 3, "ec0f", "f1d2", "Example Corp", "Key",
                      interfaces=(UsbInterface(0, 3, 0, 0, hid_fido=True), UsbInterface(1, 0x0B, 0, 0)))]
    cs = pm.NewDeviceModel.usb_choices(usbs, kb)
    assert [c.vid for c in cs] == ["ec0f", "046d"] and cs[1].input_kinds == ["keyboard", "mouse"]
    m = pm.NewDeviceModel()
    m.pick(cs[1], kb)
    assert m.category == "unknown" and m.needs_confirmation() and m.udev_access() == "none"
