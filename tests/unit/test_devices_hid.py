"""Tests for yubikey_linux.devices.hid (FIDO report descriptor detection)."""

import pytest

from helpers_core import FIDO_DESCRIPTOR, KEYBOARD_DESCRIPTOR
from yubikey_linux.devices.hid import FIDO_USAGE_PAGE, is_fido, iter_items, usage_pages


def test_constants():
    assert FIDO_USAGE_PAGE == 0xF1D0


def test_iter_items_sizes():
    # 0x05 size1, 0x06 size2, 0x07 size4, 0xC0 size0
    desc = bytes([0x05, 0x01, 0x06, 0xD0, 0xF1, 0x07, 0x01, 0x02, 0x03, 0x04, 0xC0])
    assert list(iter_items(desc)) == [(0x04, 0x01), (0x04, 0xF1D0), (0x04, 0x04030201), (0xC0, 0)]


def test_fido_descriptor():
    assert is_fido(FIDO_DESCRIPTOR)
    assert usage_pages(FIDO_DESCRIPTOR) == [0xF1D0]


def test_keyboard_descriptor_not_fido():
    assert not is_fido(KEYBOARD_DESCRIPTOR)
    assert usage_pages(KEYBOARD_DESCRIPTOR) == [0x01, 0x07]


def test_composite_descriptor():
    assert is_fido(KEYBOARD_DESCRIPTOR + FIDO_DESCRIPTOR)
    assert usage_pages(KEYBOARD_DESCRIPTOR + FIDO_DESCRIPTOR + KEYBOARD_DESCRIPTOR) == [0x01, 0x07, 0xF1D0]


@pytest.mark.parametrize("desc", [b"", bytes([0x06]), bytes([0x06, 0xD0]), bytes([0x07, 0xD0, 0xF1, 0x00])])
def test_truncated_items_stop_quietly(desc):
    assert not is_fido(desc)


def test_truncated_after_fido_still_detected():
    assert is_fido(bytes([0x06, 0xD0, 0xF1, 0x09]))


def test_long_items_skipped():
    long_item = bytes([0xFE, 0x02, 0x10, 0xAA, 0xBB])
    assert list(iter_items(long_item + bytes([0x05, 0x01]))) == [(0x04, 0x01)]
    assert is_fido(long_item + FIDO_DESCRIPTOR)


def test_long_item_truncated():
    assert list(iter_items(bytes([0xFE]))) == []
    assert list(iter_items(bytes([0xFE, 0x10, 0x00]))) == []


def test_fido_usage_page_as_usage_not_page():
    # 0x0A = local Usage (size 2) with value 0xF1D0: not a usage page
    assert not is_fido(bytes([0x0A, 0xD0, 0xF1]))


def test_fido_page_one_byte_wrong_value():
    assert not is_fido(bytes([0x05, 0xD0]))
