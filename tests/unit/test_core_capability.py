"""Tests for yubikey_linux.core.capability."""

import pytest

from yubikey_linux.core.capability import CAPABILITIES, Capability, CapabilitySet, CapabilityState as S


def test_state_values_are_strings():
    assert S.AVAILABLE == "available"
    assert S("requires_firmware") is S.REQUIRES_FIRMWARE
    assert {s.value for s in S} == {"available", "unavailable", "unsupported", "requires_firmware", "unknown"}


@pytest.mark.parametrize("name", ["fido2", "fido_u2f", "piv", "openpgp", "oath_totp", "tpm2", "hsm_native",
                                  "eddsa", "pkcs11", "challenge_response"])
def test_capability_catalog_has(name):
    assert name in CAPABILITIES and CAPABILITIES[name]


def test_capability_defaults_and_to_dict():
    c = Capability("piv")
    assert c.state is S.UNKNOWN and c.source == "knowledge-base" and c.detail == ""
    assert c.to_dict() == {"name": "piv", "state": "unknown", "source": "knowledge-base", "detail": ""}


def test_from_names():
    cs = CapabilitySet.from_names(["piv", "fido2"], S.AVAILABLE, "kb")
    assert cs.names() == ["piv", "fido2"]
    assert all(c.source == "kb" and c.state is S.AVAILABLE for c in cs.items.values())


def test_state_of_absent_is_unsupported():
    assert CapabilitySet().state("piv") is S.UNSUPPORTED
    assert CapabilitySet().has("piv") is False
    assert CapabilitySet().get("piv") is None


@pytest.mark.parametrize("state,has", [(S.AVAILABLE, True), (S.UNAVAILABLE, False), (S.UNSUPPORTED, False),
                                       (S.REQUIRES_FIRMWARE, False), (S.UNKNOWN, False)])
def test_has(state, has):
    cs = CapabilitySet()
    cs.set(Capability("piv", state))
    assert cs.has("piv") is has


def test_authoritative_always_replaces():
    cs = CapabilitySet()
    cs.set(Capability("piv", S.UNSUPPORTED, "a"))
    cs.set(Capability("piv", S.AVAILABLE, "b"))
    assert cs.get("piv").source == "b" and cs.state("piv") is S.AVAILABLE


@pytest.mark.parametrize("old,new,replaced", [
    (S.UNKNOWN, S.AVAILABLE, True),
    (S.UNKNOWN, S.UNSUPPORTED, True),
    (S.AVAILABLE, S.UNAVAILABLE, True),
    (S.AVAILABLE, S.REQUIRES_FIRMWARE, True),
    (S.AVAILABLE, S.UNKNOWN, False),
    (S.AVAILABLE, S.AVAILABLE, False),
    (S.UNAVAILABLE, S.AVAILABLE, False),
    (S.UNSUPPORTED, S.UNAVAILABLE, False),
    (S.REQUIRES_FIRMWARE, S.UNKNOWN, False),
])
def test_non_authoritative_rank(old, new, replaced):
    cs = CapabilitySet()
    cs.set(Capability("x", old, "old"))
    cs.set(Capability("x", new, "new"), authoritative=False)
    assert (cs.get("x").source == "new") is replaced


def test_non_authoritative_inserts_when_absent():
    cs = CapabilitySet()
    cs.set(Capability("x", S.UNKNOWN, "new"), authoritative=False)
    assert cs.get("x").source == "new"


def test_merge_authoritative_and_not():
    base = CapabilitySet.from_names(["piv", "fido2"], S.AVAILABLE, "kb")
    probe = CapabilitySet()
    probe.set(Capability("piv", S.UNAVAILABLE, "ykman"))
    probe.set(Capability("oath_totp", S.AVAILABLE, "ykman"))
    probe.set(Capability("fido2", S.UNKNOWN, "ykman"))
    a = CapabilitySet(dict(base.items))
    a.merge(probe)
    assert a.state("fido2") is S.UNKNOWN and a.state("piv") is S.UNAVAILABLE and a.has("oath_totp")
    b = CapabilitySet(dict(base.items))
    b.merge(probe, authoritative=False)
    assert b.state("fido2") is S.AVAILABLE and b.state("piv") is S.UNAVAILABLE


def test_any_available_and_to_list():
    cs = CapabilitySet.from_names(["piv"], S.AVAILABLE)
    cs.set(Capability("openpgp", S.UNAVAILABLE))
    assert cs.any_available(["openpgp", "piv"])
    assert not cs.any_available(["openpgp", "fido2"])
    assert not cs.any_available([])
    assert [d["name"] for d in cs.to_list()] == ["piv", "openpgp"]
    assert cs.to_list()[1]["state"] == "unavailable"
