# SPDX-License-Identifier: MIT
"""Consistency tests for the arduino-hsm hardware deliverables.

Run:  python3 -B -m pytest -p no:cacheprovider tests/hardware

Checks:
* bom.json: required fields, unique refs, every price has a source URL and
  a consultation date, incl./excl. VAT consistent with the VAT rate;
* bom.csv and cost-estimate.md are up to date with bom.json;
* scenario totals are the sums of their items;
* every signal name printed on the schematic is in VERIFIED and its excerpt
  appears verbatim in docs/research/hardware-facts.md;
* every TO VERIFY id is listed in hardware/README.md;
* the firmware button pin (once board.h exists) matches the schematic (D1/PK1);
* the generator produces the SVG sheets and, if Chrome is present, the PDFs.
"""

import csv
import io
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.dont_write_bytecode = True

REPO = Path(__file__).resolve().parents[2]
HW = REPO / "hardware"
sys.path.insert(0, str(HW / "tools"))

import make_hardware as mh  # noqa: E402

BOM = mh.load_bom()
FACTS = (REPO / "docs" / "research" / "hardware-facts.md").read_text(encoding="utf-8")
DATE = "2026-12-22"
REQUIRED_FIELDS = ["ref", "qty", "category", "description", "manufacturer", "mpn",
                   "supplier", "supplier_pn", "unit_price_excl_vat", "unit_price_incl_vat",
                   "price_source", "price_date", "notes"]


def priced(items=None):
    return [i for i in (items or BOM["items"]) if i["unit_price_excl_vat"] is not None]


# --------------------------------------------------------------------------
# bom.json
# --------------------------------------------------------------------------
def test_required_fields_present():
    for it in BOM["items"]:
        for f in REQUIRED_FIELDS:
            assert f in it, f"{it.get('ref')}: missing {f}"
        assert it["description"].strip()
        assert it["category"] in BOM["categories"], it["ref"]


def test_refs_unique():
    refs = [i["ref"] for i in BOM["items"]]
    assert len(refs) == len(set(refs))


def test_every_price_has_source_and_date():
    for it in priced():
        assert it["price_source"].startswith("https://"), it["ref"]
        assert it["price_date"] == DATE, it["ref"]
        assert it["supplier"], it["ref"]
        assert it["unit_price_incl_vat"] is not None, it["ref"]
    for c in BOM["comparison"]:
        assert c["source"].startswith("https://") and c["date"] == DATE


def test_dnp_items_are_not_priced():
    for it in BOM["items"]:
        if it["category"] == "dnp":
            assert it["unit_price_excl_vat"] is None and it["unit_price_incl_vat"] is None
        else:
            assert it["unit_price_excl_vat"] is not None, it["ref"]


def test_vat_consistent():
    rate = BOM["vat_rate"]
    for it in priced():
        ex, inc = it["unit_price_excl_vat"], it["unit_price_incl_vat"]
        assert abs(ex * (1 + rate) - inc) <= 0.01, it["ref"]


def test_price_break_qty1_matches_unit_price():
    for it in priced():
        assert abs(float(it["price_breaks_excl_vat"]["1"]) - it["unit_price_excl_vat"]) < 1e-9


def test_variant_b_replaces_an_existing_required_item():
    refs = {i["ref"]: i for i in BOM["items"]}
    for it in BOM["items"]:
        if it["category"] == "variant-b":
            assert refs[it["replaces"]]["category"] == "required"


def test_required_set_is_module_and_switch():
    req = sorted(i["ref"] for i in BOM["items"] if i["category"] == "required")
    assert req == ["M1", "SW101"]


# --------------------------------------------------------------------------
# totals
# --------------------------------------------------------------------------
def test_totals_are_item_sums():
    t = mh.totals(BOM)
    by = {i["ref"]: i for i in BOM["items"]}

    def s(refs, key):
        return round(sum(by[r]["qty"] * by[r][key] for r in refs), 2)

    a = ["M1", "SW101"]
    b = ["M1", "U201"]
    assert t["A: prototype, tactile switch (required)"] == (s(a, "unit_price_excl_vat"), s(a, "unit_price_incl_vat"))
    assert t["B: prototype, capacitive touch"] == (s(b, "unit_price_excl_vat"), s(b, "unit_price_incl_vat"))
    full = a + ["W1", "E1"]
    assert t["A + cable W1 + Hammond box E1"] == (s(full, "unit_price_excl_vat"), s(full, "unit_price_incl_vat"))
    # Known values (DigiKey FR, 2026-12-22)
    assert t["A: prototype, tactile switch (required)"] == (104.98, 125.98)
    assert t["A + cable W1 + Hammond box E1"] == (123.94, 148.73)


def test_quantity_breaks_decrease():
    c1, c10, c25 = (mh.unit_cost_at(BOM, q) for q in (1, 10, 25))
    assert c1 > c10 > c25
    assert c1 == mh.totals(BOM)["A: prototype, tactile switch (required)"][0]


# --------------------------------------------------------------------------
# generated files are up to date
# --------------------------------------------------------------------------
def test_csv_matches_json():
    on_disk = (HW / "bom.csv").read_text(encoding="utf-8")
    assert on_disk == mh.bom_csv(BOM), "bom.csv is stale: run `make hardware`"
    rows = list(csv.DictReader(io.StringIO(on_disk)))
    assert [r["ref"] for r in rows] == [i["ref"] for i in BOM["items"]]
    for r, it in zip(rows, BOM["items"]):
        assert r["price_source"] == it["price_source"]
        if it["unit_price_excl_vat"] is not None:
            assert float(r["unit_price_excl_vat"]) == pytest.approx(it["unit_price_excl_vat"], abs=0.005)


def test_cost_estimate_matches_json():
    on_disk = (HW / "cost-estimate.md").read_text(encoding="utf-8")
    assert on_disk == mh.cost_markdown(BOM), "cost-estimate.md is stale: run `make hardware`"
    for it in priced():
        assert it["price_source"] in on_disk


# --------------------------------------------------------------------------
# schematic signal names
# --------------------------------------------------------------------------
def test_verified_excerpts_are_in_facts():
    for token, excerpt in mh.VERIFIED.items():
        assert excerpt in FACTS, f"{token}: excerpt not found in hardware-facts.md"
        # the significant part of the token (name or pin number) is in the excerpt
        parts = [p for p in re.split(r"[ ,()/-]+", token) if p]
        assert any(p in excerpt for p in parts), token


def test_every_schematic_pin_is_verified():
    sheets = mh.build_sheets()
    used = {t for s in sheets for t in s.used}
    assert used <= set(mh.VERIFIED)
    # the user-facing pins must all be there
    for t in ("D1", "PK1", "GND", "+3V3", "PB7", "PB6", "PI12", "PK5", "PK6", "PK7", "0x48"):
        assert t in used, t


def test_unverified_name_is_rejected():
    s = mh.Sheet(1, 1, "t")
    with pytest.raises(mh.SchematicError):
        s.sig("PA0")


def test_to_verify_ids_documented():
    readme = (HW / "README.md").read_text(encoding="utf-8")
    svgs = "".join(s.svg() for s in mh.build_sheets())
    for tv, _, _ in mh.TO_VERIFY:
        assert tv in readme, tv
    assert "TO VERIFY" in svgs


def test_firmware_button_pin_matches():
    board_h = REPO / "firmware" / "arduino-hsm" / "src" / "portenta" / "board.h"
    if not board_h.exists():
        pytest.skip("board.h not written yet")
    text = board_h.read_text(encoding="utf-8")
    assert re.search(r"\bD1\b|\bPK_?1\b", text), "board.h must use D1 (PK1) for the button"


# --------------------------------------------------------------------------
# generator
# --------------------------------------------------------------------------
def test_generator_svg_csv_md(tmp_path):
    out = mh.generate(tmp_path, pdf=False, log=lambda *_: None)
    for name in mh.SHEET_FILES:
        svg = out[name].read_text(encoding="utf-8")
        assert svg.startswith("<svg") and svg.rstrip().endswith("</svg>")
        assert "arduino-hsm" in svg and f"of {len(mh.SHEET_FILES)}" in svg
    assert (tmp_path / "bom.csv").read_text() == mh.bom_csv(BOM)


@pytest.mark.skipif(mh.find_chrome() is None, reason="Chrome/Chromium not installed")
def test_generator_pdfs(tmp_path):
    r = subprocess.run([sys.executable, "-B", str(HW / "tools" / "make_hardware.py"),
                        "--out", str(tmp_path)], capture_output=True, text=True, timeout=600)
    assert r.returncode == 0, r.stderr
    for name in ("arduino-hsm-schematic.pdf", "arduino-hsm-bom.pdf"):
        assert (tmp_path / name).read_bytes()[:5] == b"%PDF-"
    # The schematic PDF is the full book: the sheets are its landscape pages.
    pypdf = pytest.importorskip("pypdf")
    reader = pypdf.PdfReader(str(tmp_path / "arduino-hsm-schematic.pdf"))
    landscape = [p for p in reader.pages if float(p.mediabox.width) > float(p.mediabox.height)]
    assert len(landscape) == len(mh.SHEET_FILES)
    assert len(reader.pages) > len(mh.SHEET_FILES) + 5


def test_book_includes_every_markdown_file():
    sys.path.insert(0, str(HW / "tools"))
    sys.dont_write_bytecode = True
    import make_book
    sources = {p.source.resolve() for p in make_book.collect_parts() if p.source is not None}
    missing = [m for m in make_book.all_markdown() if m.resolve() not in sources]
    assert not missing, missing


def test_committed_pdfs_exist():
    for name in ("arduino-hsm-schematic.pdf", "arduino-hsm-bom.pdf"):
        assert (HW / name).read_bytes()[:5] == b"%PDF-"


def test_no_pycache():
    assert not list(REPO.joinpath("hardware").rglob("__pycache__"))
    assert not list(REPO.joinpath("tests", "hardware").rglob("__pycache__"))
