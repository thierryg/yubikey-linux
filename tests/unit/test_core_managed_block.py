"""Tests for yubikey_linux.core.managed_block (pure text functions)."""

import pytest

from yubikey_linux.core.errors import ConfigurationError
from yubikey_linux.core.managed_block import (find_block, get_block, list_blocks, markers, remove_block,
                                              upsert_block)

B = "# BEGIN yubikey-linux:x"
E = "# END yubikey-linux:x"


@pytest.mark.parametrize("bid", ["pam-u2f", "a.b_c-1", "X", "0"])
def test_markers_valid(bid):
    begin, end = markers(bid)
    assert begin == f"# BEGIN yubikey-linux:{bid}" and end == f"# END yubikey-linux:{bid}"


def test_markers_custom_comment():
    assert markers("x", "//") == ("// BEGIN yubikey-linux:x", "// END yubikey-linux:x")


@pytest.mark.parametrize("bid", ["", "a b", "a/b", "a:b", "é", "x\n", "a*"])
def test_markers_invalid(bid):
    with pytest.raises(ValueError):
        markers(bid)


def test_find_absent():
    assert find_block("a\nb\n", "x") is None
    assert get_block("", "x") is None


def test_find_and_get():
    text = f"a\n{B}\nl1\nl2\n{E}\nz\n"
    assert find_block(text, "x") == (1, 4)
    assert get_block(text, "x") == "l1\nl2"


def test_get_empty_body():
    assert get_block(f"{B}\n{E}\n", "x") == ""


def test_markers_tolerate_indentation():
    assert find_block(f"  {B}  \nbody\n\t{E}\n", "x") == (0, 2)


@pytest.mark.parametrize("text", [
    f"{B}\nbody\n",                  # unterminated
    f"body\n{E}\n",                  # end only
    f"{E}\nbody\n{B}\n",             # reversed
    f"{B}\n{B}\n{E}\n",              # duplicated begin
    f"{B}\n{E}\n{B}\n{E}\n",         # two blocks
    f"{B}\n{E}\n{E}\n",              # duplicated end
])
def test_corrupted_blocks(text):
    with pytest.raises(ConfigurationError) as ei:
        find_block(text, "x")
    assert ei.value.exit_code == 8 and "corrupted" in str(ei.value) and ei.value.hint
    with pytest.raises(ConfigurationError):
        upsert_block(text, "x", "new")
    with pytest.raises(ConfigurationError):
        remove_block(text, "x")


def test_other_block_ids_do_not_interfere():
    text = "# BEGIN yubikey-linux:y\n# END yubikey-linux:y\n"
    assert find_block(text, "x") is None
    assert find_block(text, "y") == (0, 1)


def test_upsert_append_end():
    out = upsert_block("a\nb", "x", "body\n")
    assert out == f"a\nb\n{B}\nbody\n{E}\n"


def test_upsert_empty_text():
    assert upsert_block("", "x", "l") == f"{B}\nl\n{E}\n"


def test_upsert_replace_keeps_position():
    text = f"a\n{B}\nold\n{E}\nz\n"
    assert upsert_block(text, "x", "n1\nn2") == f"a\n{B}\nn1\nn2\n{E}\nz\n"


def test_upsert_replace_ignores_position():
    text = f"a\n{B}\nold\n{E}\nz\n"
    assert upsert_block(text, "x", "n", position="start") == f"a\n{B}\nn\n{E}\nz\n"


def test_upsert_idempotent():
    once = upsert_block("a\n", "x", "body")
    assert upsert_block(once, "x", "body") == once


def test_upsert_start_after_leading_comments():
    text = "#%PAM-1.0\n# comment\n\nauth required pam_unix.so\n"
    out = upsert_block(text, "x", "auth sufficient pam_u2f.so")
    assert out.splitlines() == ["#%PAM-1.0", "# comment", "", "auth required pam_unix.so", B,
                                "auth sufficient pam_u2f.so", E]
    out = upsert_block(text, "x", "auth sufficient pam_u2f.so", position="start")
    assert out.splitlines()[3:6] == [B, "auth sufficient pam_u2f.so", E]
    assert out.splitlines()[6] == "auth required pam_unix.so"


def test_upsert_start_only_comments():
    out = upsert_block("# a\n# b\n", "x", "y", position="start")
    assert out.splitlines() == ["# a", "# b", B, "y", E]


ANCHOR_TEXT = "auth a\nauth common\nsession s\nauth common\n"


@pytest.mark.parametrize("position,expected_index", [("before", 1), ("after", 2), ("after_last", 4)])
def test_upsert_anchor(position, expected_index):
    out = upsert_block(ANCHOR_TEXT, "x", "NEW", position=position, anchor=r"^auth common")
    lines = out.splitlines()
    assert lines[expected_index] == B and lines[expected_index + 1] == "NEW"


def test_upsert_anchor_not_found_appends():
    out = upsert_block(ANCHOR_TEXT, "x", "NEW", position="before", anchor="nomatch")
    assert out.splitlines()[-3:] == [B, "NEW", E]


def test_upsert_anchor_position_without_anchor_appends():
    out = upsert_block(ANCHOR_TEXT, "x", "NEW", position="before")
    assert out.splitlines()[-1] == E


def test_upsert_unknown_position_appends():
    assert upsert_block("a", "x", "b", position="weird").splitlines() == ["a", B, "b", E]


def test_upsert_custom_comment():
    out = upsert_block("x", "id", "y", comment=";")
    assert "; BEGIN yubikey-linux:id" in out and "; END yubikey-linux:id" in out


def test_remove_block():
    text = f"a\n{B}\nbody\n{E}\nz\n"
    assert remove_block(text, "x") == "a\nz\n"


def test_remove_absent_unchanged():
    assert remove_block("a\nb", "x") == "a\nb"


def test_remove_only_block_gives_empty():
    assert remove_block(f"{B}\nb\n{E}\n", "x") == ""


def test_roundtrip_upsert_remove():
    original = "line1\nline2\n"
    assert remove_block(upsert_block(original, "x", "body"), "x") == original


def test_list_blocks():
    text = (f"{B}\n{E}\n  # BEGIN yubikey-linux:pam.u2f  \n# END yubikey-linux:pam.u2f\n"
            "# BEGIN other:z\n// BEGIN yubikey-linux:c\n")
    assert list_blocks(text) == ["x", "pam.u2f"]
    assert list_blocks(text, comment="//") == ["c"]
    assert list_blocks("") == []
