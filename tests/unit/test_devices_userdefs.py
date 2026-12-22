"""User device definitions (devices.d), schema validation and identification specificity."""

import json
import os

import pytest

from yubikey_linux.devices import userdefs
from yubikey_linux.devices.identify import IdentificationChain
from yubikey_linux.devices.knowledge import KnowledgeBase, validate_entry
from yubikey_linux.devices.model import UsbDevice, UsbInterface
from yubikey_linux.system.udev import render_rules

CATS = {"security_key": "", "hsm": "", "unknown": ""}
BUILTIN = {
    "categories": CATS,
    "devices": [
        {"id": "yk5", "vendor": "Yubico", "model": "YubiKey 5", "category": "security_key",
         "match": {"vid": "1050", "pid": "0407"}, "capabilities": ["fido2"]},
        {"id": "generic-se050", "vendor": "OSHW", "model": "SE050 thing", "category": "hsm",
         "match": {"product_regex": "(?i)se050"}, "confidence": "product"},
    ],
}


def entry(**kw):
    e = {"id": "my-key", "vendor": "ACME", "model": "Key 1", "category": "security_key",
         "match": {"vid": "abcd", "pid": "0001"}, "usb_interfaces": ["fido", "ccid"],
         "capabilities": ["fido2", "piv"]}
    e.update(kw)
    return e


def write(folder, name, data):
    folder.mkdir(parents=True, exist_ok=True)
    p = folder / name
    p.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return p


def usb(vid="abcd", pid="0001", product="Key 1", kinds=()):
    ifaces = tuple(UsbInterface(i, 3, 0, 0, hid_fido=True) if k == "fido" else UsbInterface(i, 0x0B, 0, 0)
                   for i, k in enumerate(kinds))
    return UsbDevice("1-1", 1, 2, vid, pid, "m", product, "", "1.00", "12", 0, ifaces, ())


# ---------------------------------------------------------------- validation
def test_validate_entry_ok():
    assert validate_entry(entry(), CATS) == []


@pytest.mark.parametrize("mutation,needle", [
    ({"id": "Bad Id"}, "invalid id"),
    ({"category": "toaster"}, "unknown category"),
    ({"match": {}}, "missing required field 'match'"),
    ({"match": {"vid": "12345"}}, "4 hexadecimal"),
    ({"match": {"pid": "0001"}}, "needs match.vid"),
    ({"match": {"vid": "abcd", "serial": "x"}}, "unknown match key"),
    ({"match": {"product_regex": "(unclosed"}}, "not a valid regular expression"),
    ({"capabilities": ["teleport"]}, "unknown capability"),
    ({"usb_interfaces": ["bluetooth"]}, "unknown USB interface"),
    ({"confidence": "guess"}, "unknown confidence"),
    ({"vendor": ""}, "missing required field 'vendor'"),
])
def test_validate_entry_errors(mutation, needle):
    errs = validate_entry(entry(**mutation), CATS)
    assert any(needle in e for e in errs), errs


def test_validate_entry_not_an_object():
    assert validate_entry(["x"]) == ["entry must be a JSON object"]


# ---------------------------------------------------------------- loading
def test_load_with_user_adds_and_reports(tmp_path):
    d = tmp_path / "devices.d"
    write(d, "a.json", entry())
    write(d, "b.json", "{not json")
    write(d, "c.json", entry(id="bad", category="toaster"))
    kb = KnowledgeBase.load_with_user([d], BUILTIN)
    assert kb.get("my-key").vendor == "ACME"
    assert kb.raw["devices"][0]["id"] == "my-key"          # new user entries come first
    assert kb.user_sources == {"my-key": str(d / "a.json")}
    assert any("b.json: invalid JSON" in e for e in kb.user_errors)
    assert any("c.json: unknown category" in e for e in kb.user_errors)
    assert kb.get("bad") is None and kb.get("yk5") is not None


def test_user_entry_overrides_builtin_by_id(tmp_path):
    d = tmp_path / "d"
    write(d, "yk5.json", entry(id="yk5", model="Overridden", match={"vid": "1050", "pid": "0407"}))
    kb = KnowledgeBase.load_with_user([d], BUILTIN)
    assert kb.get("yk5").model == "Overridden"
    assert [x.id for x in kb.devices].count("yk5") == 1


def test_later_directory_wins(tmp_path):
    write(tmp_path / "sys", "k.json", entry(model="system"))
    write(tmp_path / "user", "k.json", entry(model="user"))
    kb = KnowledgeBase.load_with_user([tmp_path / "sys", tmp_path / "user"], BUILTIN)
    assert kb.get("my-key").model == "user" and len(kb.devices) == 3
    assert kb.user_sources["my-key"].endswith(os.path.join("user", "k.json"))


def test_devices_list_file_and_missing_dir(tmp_path):
    d = tmp_path / "d"
    write(d, "many.json", {"devices": [entry(id="k1"), entry(id="k2", match={"vid": "abcd", "pid": "0002"})]})
    write(d, "broken.json", {"devices": "nope"})
    kb = KnowledgeBase.load_with_user([tmp_path / "absent", d], BUILTIN)
    assert kb.get("k1") and kb.get("k2")
    assert any("'devices' must be a list" in e for e in kb.user_errors)


def test_builtin_not_mutated(tmp_path):
    import copy
    ref = copy.deepcopy(BUILTIN)
    write(tmp_path, "x.json", entry())
    KnowledgeBase.load_with_user([tmp_path], BUILTIN)
    assert BUILTIN == ref


def test_user_definition_identifies_device_and_feeds_udev(tmp_path):
    write(tmp_path, "x.json", entry())
    kb = KnowledgeBase.load_with_user([tmp_path], BUILTIN)
    ident = IdentificationChain(kb).identify(usb())
    assert (ident.vendor, ident.model, ident.confidence, ident.known.id) == ("ACME", "Key 1", "vidpid", "my-key")
    assert 'ATTRS{idVendor}=="abcd", ATTRS{idProduct}=="0001"' in render_rules(kb.raw)


# ---------------------------------------------------------------- store
def test_store_save_list_delete_export(tmp_path):
    st = userdefs.UserDeviceStore(tmp_path / "devices.d")
    p = st.save(entry(), CATS)
    assert p == tmp_path / "devices.d" / "my-key.json"
    assert oct(p.stat().st_mode & 0o777) == "0o644"
    assert st.list()[0]["model"] == "Key 1"
    text = userdefs.export_definition(entry())
    data = json.loads(text)
    assert data["id"] == "my-key" and "$schema_note" in data
    # an exported file dropped in devices.d loads (the note is ignored)
    write(tmp_path / "devices.d", "exported.json", text.replace("my-key", "my-key-2"))
    kb = KnowledgeBase.load_with_user([tmp_path / "devices.d"], BUILTIN)
    assert kb.get("my-key-2") is not None and not kb.user_errors
    assert st.delete("my-key") and not st.delete("my-key")


def test_store_rejects_invalid(tmp_path):
    st = userdefs.UserDeviceStore(tmp_path)
    with pytest.raises(ValueError, match="unknown capability"):
        st.save(entry(capabilities=["nope"]), CATS)
    with pytest.raises(ValueError):
        st.path_for("../evil")


def test_default_dirs(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.delenv("SUDO_USER", raising=False)
    monkeypatch.delenv("PKEXEC_UID", raising=False)
    dirs = userdefs.default_dirs()
    assert dirs[0] == userdefs.SYSTEM_DIR
    assert dirs[-1] == tmp_path / "yubikey-linux" / "devices.d"


def test_read_definitions_unreadable_dir(tmp_path):
    f = tmp_path / "file"
    f.write_text("x")
    entries, errors = userdefs.read_definitions(f)
    assert entries == [] and errors == []


# ---------------------------------------------------------------- specificity
def test_by_vid_pid_prefers_product_constrained_entry():
    raw = {"devices": [
        {"id": "plain", "vendor": "v", "model": "plain", "category": "c", "match": {"vid": "1209", "pid": "0001"}},
        {"id": "special", "vendor": "v", "model": "s", "category": "c",
         "match": {"vid": "1209", "pid": "0001", "product_regex": "(?i)special"}},
    ]}
    kb = KnowledgeBase.load(raw)
    assert kb.by_vid_pid("1209", "0001", "My SPECIAL board").id == "special"
    assert kb.by_vid_pid("1209", "0001", "other").id == "plain"
    assert kb.by_vid_pid("1209", "0001").id == "special"       # no product: regex not consulted


def test_by_product_prefers_same_vendor():
    raw = {"devices": [
        {"id": "generic", "vendor": "v", "model": "g", "category": "c", "match": {"product_regex": "se050"}},
        {"id": "other-vendor", "vendor": "v", "model": "o", "category": "c",
         "match": {"vid": "aaaa", "pid": "0001", "product_regex": "se050"}},
        {"id": "mine", "vendor": "v", "model": "m", "category": "c",
         "match": {"vid": "1209", "pid": "0001", "product_regex": "se050"}},
    ]}
    kb = KnowledgeBase.load(raw)
    assert kb.by_product("x se050", "1209").id == "mine"
    assert kb.by_product("x se050", "bbbb").id == "generic"
    assert kb.by_product("x se050").id == "generic"
    assert kb.by_product("", "1209") is None


# ---------------------------------------------------------------- packaged arduino-hsm
PRODUCT = "arduino-hsm Portenta H7 SE050 FIDO+CCID"


def test_packaged_arduino_hsm_entry():
    kb = KnowledgeBase.load()
    d = kb.get("arduino-hsm")
    assert d.match == {"vid": "1209", "pid": "0001", "product_regex": "(?i)arduino-hsm"}
    assert set(d.capabilities) == {"fido2", "fido_u2f", "openpgp", "piv", "oath_totp", "oath_hotp",
                                   "challenge_response", "otp_yubico"}
    assert set(d.usb_interfaces) == {"fido", "otp", "ccid"}
    assert "uncertified" in d.notes.lower()


def test_arduino_hsm_wins_over_generic_se050_rule():
    kb = KnowledgeBase.load()
    chain = IdentificationChain(kb)
    ident = chain.identify(usb("1209", "0001", PRODUCT, ("fido", "ccid")))
    assert ident.known.id == "arduino-hsm" and ident.confidence == "vidpid"
    # another PID of the same project: still the specific entry (product rule, vendor-bound)
    ident = chain.identify(usb("1209", "0002", PRODUCT))
    assert ident.known.id == "arduino-hsm" and ident.confidence == "product"
    # a different board on the shared test PID is not mistaken for arduino-hsm
    ident = chain.identify(usb("1209", "0001", "Some RP2040 SE050 board"))
    assert ident.known.id == "rp2040-se050-oshw"
    ident = chain.identify(usb("1209", "0001", "random dev board"))
    assert ident.known is None or ident.known.id != "arduino-hsm"


def test_arduino_hsm_udev_rule():
    assert 'ATTRS{idVendor}=="1209", ATTRS{idProduct}=="0001"' in render_rules(KnowledgeBase.load().raw)
