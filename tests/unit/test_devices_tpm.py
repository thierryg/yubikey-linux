"""Tests for yubikey_linux.devices.tpm (fake /sys/class/tpm and /dev)."""

import os

import pytest

from helpers_core import write_tree
from yubikey_linux.core.capability import CapabilityState
from yubikey_linux.devices.tpm import SYSFS_TPM, TpmDetector


@pytest.fixture
def roots(tmp_path):
    s, d = tmp_path / "sys", tmp_path / "dev"
    s.mkdir()
    d.mkdir()
    return s, d


def test_missing_root(tmp_path):
    assert TpmDetector(str(tmp_path / "nope")).list() == []
    assert SYSFS_TPM == "/sys/class/tpm"


def test_tpm2_with_rm_node(roots):
    s, d = roots
    write_tree(s, {"tpm0": {"tpm_version_major": "2\n",
                            "device": {"description": "TPM 2.0 Device", "hid": "MSFT0101",
                                       "firmware_version": "7.2.3.1"}},
                   "tpmrm0": {"tpm_version_major": "2\n"}})
    (d / "tpmrm0").write_text("")
    (d / "tpm0").write_text("")
    (dev,) = TpmDetector(str(s), str(d)).list()
    assert dev.id == "tpm:tpm0" and dev.vendor == "TPM 2.0 Device" and dev.model == "TPM 2.0 (MSFT0101)"
    assert dev.category == "trusted_platform" and dev.transport == "tpm" and dev.confidence == "sysfs"
    assert dev.firmware == "7.2.3.1"
    assert dev.capabilities.state("tpm2") is CapabilityState.AVAILABLE
    assert dev.capabilities.get("tpm2").detail == "TPM 2.0"
    assert str(d / "tpmrm0") in dev.notes
    if os.geteuid() != 0:
        os.chmod(d / "tpmrm0", 0o000)
        assert "no access" in TpmDetector(str(s), str(d)).list()[0].notes
    else:
        assert "no access" not in dev.notes


def test_tpm12_modalias_and_plain_node(roots):
    s, d = roots
    write_tree(s, {"tpm0": {"tpm_version_major": "1", "device": {"modalias": "pnp:dIFX0102"}}})
    (dev,) = TpmDetector(str(s), str(d)).list()
    assert dev.model == "TPM 1.2 (pnp:dIFX0102)" and dev.vendor == "TPM"
    assert dev.capabilities.state("tpm2") is CapabilityState.UNSUPPORTED
    assert str(d / "tpm0") in dev.notes and "no access" in dev.notes


def test_unknown_version(roots):
    s, d = roots
    write_tree(s, {"tpm0": {}})
    (dev,) = TpmDetector(str(s), str(d)).list()
    assert dev.model == "TPM unknown" and dev.firmware == ""
    assert dev.capabilities.state("tpm2") is CapabilityState.UNSUPPORTED


def test_multiple_and_non_tpm_entries(roots):
    s, d = roots
    write_tree(s, {"tpm1": {"tpm_version_major": "2"}, "tpm0": {"tpm_version_major": "2"},
                   "tpmrm0": {}, "other": {}})
    assert [x.id for x in TpmDetector(str(s), str(d)).list()] == ["tpm:tpm0", "tpm:tpm1"]
