"""Validity of the packaged data files (devices.json, dependencies.json)."""

import re

import pytest

from yubikey_linux.core.capability import CAPABILITIES
from yubikey_linux.data import DATA_DIR, load_json
from yubikey_linux.devices.knowledge import KnowledgeBase
from yubikey_linux.devices.model import UsbInterface
from yubikey_linux.system.dependencies import DependencyCatalog
from yubikey_linux.system.distro import FAMILIES

DEVICES = load_json("devices.json")
DEPS = load_json("dependencies.json")
KINDS = {"binary", "file", "library", "pam_module", "python_module"}
IFACE_KINDS = {"ccid", "fido", "hid", "otp", "mass_storage", "vendor"}
CONFIDENCES = {"vidpid", "vendor", "product", "atr"}


def test_data_dir_contains_files():
    assert (DATA_DIR / "devices.json").is_file() and (DATA_DIR / "dependencies.json").is_file()


def test_load_json_missing():
    with pytest.raises(FileNotFoundError):
        load_json("nope.json")


def test_devices_top_level():
    assert DEVICES["schema_version"] >= 1
    assert {"vendors", "categories", "devices"} <= set(DEVICES)
    assert "unknown" in DEVICES["categories"]


def test_devices_load_as_knowledge_base():
    kb = KnowledgeBase.load(DEVICES)
    assert len(kb.devices) == len(DEVICES["devices"])


@pytest.mark.parametrize("dev", DEVICES["devices"], ids=lambda d: d["id"])
def test_device_entry(dev):
    for key in ("id", "vendor", "model", "category", "match"):
        assert dev.get(key), key
    assert re.fullmatch(r"[a-z0-9][a-z0-9-]*", dev["id"])
    assert dev["category"] in DEVICES["categories"]
    m = dev["match"]
    assert m and set(m) <= {"vid", "pid", "product_regex", "atr_regex"}
    for k in ("vid", "pid"):
        if k in m:
            assert re.fullmatch(r"[0-9a-f]{4}", m[k]), (k, m[k])
    if "pid" in m:
        assert "vid" in m
    for k in ("product_regex", "atr_regex"):
        if k in m:
            re.compile(m[k])
    for c in dev.get("capabilities", []):
        assert c in CAPABILITIES
    assert set(dev.get("usb_interfaces", [])) <= IFACE_KINDS
    assert dev.get("confidence", "vidpid") in CONFIDENCES


def test_device_vidpid_unique():
    pairs = [(d["match"]["vid"], d["match"].get("pid")) for d in DEVICES["devices"] if "vid" in d["match"]]
    assert len(pairs) == len(set(pairs))


def test_vendors_keys_are_hex():
    for vid in DEVICES["vendors"]:
        assert re.fullmatch(r"[0-9a-f]{4}", vid)


def test_every_matched_vid_has_vendor_name():
    for d in DEVICES["devices"]:
        vid = d["match"].get("vid")
        if vid:
            assert vid in DEVICES["vendors"], d["id"]


def test_interface_kind_labels_match_model():
    produced = {UsbInterface(0, 0x0B, 0, 0).kind, UsbInterface(0, 3, 0, 0, hid_fido=True).kind,
                UsbInterface(0, 3, 0, 0).kind, UsbInterface(0, 3, 1, 1).kind, UsbInterface(0, 8, 0, 0).kind,
                UsbInterface(0, 0xFF, 0, 0).kind}
    assert produced == IFACE_KINDS


def test_dependencies_top_level():
    assert DEPS["schema_version"] >= 1 and DEPS["dependencies"]
    assert DEPS["extra_repositories"]["rhel"]["packages"] == ["epel-release"]


def test_dependency_ids_unique():
    ids = [d["id"] for d in DEPS["dependencies"]]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("dep", DEPS["dependencies"], ids=lambda d: d["id"])
def test_dependency_entry(dep):
    assert dep["kind"] in KINDS
    assert dep["probe"] and all(isinstance(p, str) and p for p in dep["probe"])
    assert dep["description"]
    assert set(dep["packages"]) <= set(FAMILIES)
    for fam, pkgs in dep["packages"].items():
        assert isinstance(pkgs, list)
        for spec in pkgs:
            assert spec and all(alt.strip() for alt in spec.split("|")), (fam, spec)
            if fam == "gentoo":
                assert all("/" in alt for alt in spec.split("|")), spec
    if dep["kind"] == "file":
        assert all(p.startswith("/") for p in dep["probe"])
    if dep["kind"] in ("pam_module", "library"):
        assert all("/" not in p for p in dep["probe"])
    assert isinstance(dep.get("required", False), bool)
    assert isinstance(dep.get("used_by", []), list)


def test_required_dependencies_have_packages_everywhere():
    for d in DEPS["dependencies"]:
        if d.get("required"):
            assert set(d["packages"]) == set(FAMILIES), d["id"]


def test_services_section():
    for s in DEPS["services"]:
        assert s["id"] and s["systemd"] and s["openrc"]


def test_catalog_builds_from_packaged_file():
    cat = DependencyCatalog()
    assert len(cat.dependencies) == len(DEPS["dependencies"]) and "core" in cat.groups()
    for fam in FAMILIES:
        assert cat.all_packages(fam)
