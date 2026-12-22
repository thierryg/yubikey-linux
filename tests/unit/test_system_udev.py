"""Tests for yubikey_linux.system.udev (rules dirs under tmp_path)."""

import os

import pytest

from yubikey_linux.core.runner import DryRunRunner, ScriptedRunner
from yubikey_linux.core.transaction import CommandChange, FileContentChange, Transaction
from yubikey_linux.system import udev
from yubikey_linux.system.udev import RULES_NAME, RULES_PATH, UdevManager, UdevStatus, render_rules, vendor_ids

DB = {"devices": [
    {"id": "yk", "vendor": "Yubico", "model": "YubiKey 5", "category": "security_key",
     "match": {"vid": "1050", "pid": "0407"}, "usb_interfaces": ["otp", "fido", "ccid"]},
    {"id": "hsm", "vendor": "Yubico", "model": "YubiHSM 2", "category": "hsm",
     "match": {"vid": "1050", "pid": "0030"}, "usb_interfaces": ["vendor"]},
    {"id": "nk", "vendor": "Nitrokey", "model": "Nitrokey 3", "category": "security_key",
     "match": {"vid": "20A0", "pid": "42B2"}, "usb_interfaces": ["fido", "ccid"]},
    {"id": "nk-dup", "vendor": "Nitrokey", "model": "dup", "category": "security_key",
     "match": {"vid": "20a0", "pid": "42b2"}},
    {"id": "ft", "vendor": "Feitian", "model": "any", "category": "authentication_device",
     "match": {"vid": "096e"}},
    {"id": "luna", "vendor": "Thales", "model": "Luna", "category": "hsm",
     "match": {"product_regex": "(?i)luna"}},
]}


def test_vendor_ids_distinct_lowercase():
    assert vendor_ids(DB) == ["1050", "20a0", "096e"]


def test_vendor_ids_mixed_case_dedup():
    db = {"devices": [{"match": {"vid": "20a0"}}, {"match": {"vid": "20A0"}}, {"match": {}}, {}]}
    assert vendor_ids(db) == ["20a0"]


def test_vendor_ids_packaged_db():
    vids = vendor_ids()
    assert "1050" in vids and len(vids) == len(set(vids)) and all(v == v.lower() for v in vids)


def test_render_rules_structure():
    text = render_rules(DB)
    lines = text.splitlines()
    assert lines[0].startswith("# 70-yubikey-linux.rules")
    assert 'ACTION=="remove", GOTO="yubikey_linux_end"' in lines
    assert 'SUBSYSTEM=="hidraw", ENV{ID_SECURITY_TOKEN}=="1", TAG+="uaccess"' in lines
    assert lines[-1] == 'LABEL="yubikey_linux_end"' and text.endswith("\n")
    assert "MODE=" not in text  # uaccess, never world-writable


def test_render_rules_per_device():
    text = render_rules(DB)
    assert "# Yubico YubiKey 5" in text
    assert ('SUBSYSTEM=="hidraw", KERNEL=="hidraw*", ATTRS{idVendor}=="1050", ATTRS{idProduct}=="0407", '
            'TAG+="uaccess"') in text
    # HSM (vendor interface) also gets a raw USB rule
    assert ('SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device", ATTR{idVendor}=="1050", ATTR{idProduct}=="0030", '
            'TAG+="uaccess"') in text
    # no usb_device rule for the YubiKey itself
    assert 'ATTR{idProduct}=="0407"' not in text


def test_render_rules_lowercases_and_dedups():
    text = render_rules(DB)
    assert 'ATTRS{idVendor}=="20a0", ATTRS{idProduct}=="42b2"' in text
    assert "20A0" not in text and "42B2" not in text
    assert "# Nitrokey dup" not in text


def test_render_rules_vendor_only_and_skips_regex():
    text = render_rules(DB)
    assert 'SUBSYSTEM=="hidraw", KERNEL=="hidraw*", ATTRS{idVendor}=="096e", TAG+="uaccess"' in text
    assert "Luna" not in text


def test_render_rules_category_hsm_without_vendor_iface():
    db = {"devices": [{"id": "h", "vendor": "V", "model": "M", "category": "hsm", "match": {"vid": "abcd"}}]}
    assert 'SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device", ATTR{idVendor}=="abcd", TAG+="uaccess"' in render_rules(db)


def test_render_rules_packaged_db_is_stable():
    assert render_rules() == render_rules()
    assert 'ATTRS{idVendor}=="1050", ATTRS{idProduct}=="0030"' in render_rules()


# ---------------------------------------------------------------- status
@pytest.fixture
def dirs(tmp_path):
    d1, d2 = tmp_path / "etc", tmp_path / "lib"
    d1.mkdir()
    d2.mkdir()
    return d1, d2


def mgr(dirs, own=None):
    return UdevManager(ScriptedRunner(), rules_dirs=[str(d) for d in dirs],
                       rules_path=str(own or dirs[0] / RULES_NAME))


def test_status_nothing(dirs):
    st = mgr(dirs).status(DB)
    assert not st.ok and not st.own_rules_installed and not st.own_rules_current
    assert st.rule_files == [] and st.covered_vendors == [] and st.uncovered_vendors == ["1050", "20a0", "096e"]
    assert not st.generic_fido_rule


def test_status_own_rules_current(dirs):
    m = mgr(dirs)
    (dirs[0] / RULES_NAME).write_text(render_rules(DB))
    st = m.status(DB)
    assert st.ok and st.own_rules_installed and st.own_rules_current and st.generic_fido_rule
    assert st.covered_vendors == ["096e", "1050", "20a0"] and st.uncovered_vendors == []
    assert st.rule_files == [str(dirs[0] / RULES_NAME)]


def test_status_own_rules_outdated(dirs):
    (dirs[0] / RULES_NAME).write_text(render_rules(DB) + "# edited\n")
    st = mgr(dirs).status(DB)
    assert st.own_rules_installed and not st.own_rules_current and st.ok


def test_status_distribution_rules_partial(dirs):
    (dirs[1] / "70-u2f.rules").write_text('KERNEL=="hidraw*", ENV{ID_FIDO_TOKEN}=="1", TAG+="uaccess"\n')
    (dirs[1] / "69-yubikey.rules").write_text('ATTRS{idVendor} == "1050", TAG+="uaccess"\n')
    (dirs[1] / "50-other.rules").write_text('SUBSYSTEM=="net"\n')
    (dirs[1] / "notes.txt").write_text('ATTRS{idVendor}=="20a0"\n')
    st = mgr(dirs).status(DB)
    assert st.generic_fido_rule and st.covered_vendors == ["1050"]
    assert st.uncovered_vendors == ["20a0", "096e"] and not st.ok
    assert [os.path.basename(f) for f in st.rule_files] == ["69-yubikey.rules", "70-u2f.rules"]


def test_status_vendor_case_insensitive(dirs):
    (dirs[0] / "x.rules").write_text('ATTRS{idVendor}=="20A0"\nATTRS{idVendor}=="1050"\nATTRS{idVendor}=="096E"\n'
                                     'ENV{ID_SECURITY_TOKEN}=="1"\n')
    st = mgr(dirs).status(DB)
    assert st.ok and st.uncovered_vendors == []


def test_status_unreadable_rule_file_skipped(dirs):
    (dirs[0] / "broken.rules").mkdir()  # a directory named *.rules -> OSError on open
    assert mgr(dirs).status(DB).rule_files == []


def test_status_missing_dir_ignored(tmp_path):
    m = UdevManager(ScriptedRunner(), rules_dirs=[str(tmp_path / "missing")], rules_path=str(tmp_path / "r"))
    assert m.status(DB).rule_files == []


def test_status_ok_property_matrix():
    assert UdevStatus(False, False, generic_fido_rule=True).ok
    assert UdevStatus(True, False).ok
    assert not UdevStatus(True, True, uncovered_vendors=["x"]).ok
    assert not UdevStatus(False, False).ok
    d = UdevStatus(True, True).to_dict()
    assert d["ok"] is True and set(d) == {"ok", "own_rules_installed", "own_rules_current", "rule_files",
                                         "covered_vendors", "uncovered_vendors", "generic_fido_rule"}


# ---------------------------------------------------------------- plans
def test_install_plan(dirs):
    m = mgr(dirs)
    plan = m.install_plan(DB)
    assert plan.usage_id == "udev" and plan.requires_root
    fc = plan.changes[0]
    assert isinstance(fc, FileContentChange) and fc.content == render_rules(DB) and fc.mode == 0o644
    assert [c.argv for c in plan.changes[1:]] == [
        ["udevadm", "control", "--reload-rules"],
        ["udevadm", "trigger", "--subsystem-match=hidraw", "--subsystem-match=usb"]]


def test_install_plan_applies_into_tmp(dirs):
    m = mgr(dirs)
    d = DryRunRunner()
    Transaction(m.install_plan(DB), d).execute()
    assert (dirs[0] / RULES_NAME).read_text() == render_rules(DB)
    assert d.recorded[0][0] == "udevadm"
    assert m.status(DB).own_rules_current


def test_remove_plan(dirs):
    plan = mgr(dirs).remove_plan()
    assert isinstance(plan.changes[0], CommandChange)
    assert plan.changes[0].argv == ["rm", "-f", str(dirs[0] / RULES_NAME)]
    assert len(plan.changes) == 3 and all(c.requires_root for c in plan.changes)


def test_default_paths():
    assert RULES_PATH == "/etc/udev/rules.d/70-yubikey-linux.rules"
    assert UdevManager(ScriptedRunner()).rules_path == RULES_PATH


def test_node_access(tmp_path):
    ok = tmp_path / "hidraw0"
    ok.write_text("")
    m = UdevManager(ScriptedRunner())
    assert m.node_access([str(ok), str(tmp_path / "absent")]) == []
    if os.geteuid() != 0:
        os.chmod(ok, 0o400)
        assert m.node_access([str(ok)]) == [str(ok)]


@pytest.mark.parametrize("rc,ok", [(0, True), (1, False)])
def test_reload(rc, ok):
    r = ScriptedRunner().add(["udevadm", "control", "--reload-rules"], returncode=rc)
    assert UdevManager(r).reload() is ok
    assert r.commands() == [["udevadm", "control", "--reload-rules"]]
