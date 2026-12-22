#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Generate the arduino-hsm hardware documents.

Outputs (default directory: ``hardware/``):

* ``schematic/sheet-<n>-<name>.svg``  one SVG per schematic sheet (A4 landscape)
* ``arduino-hsm-schematic.pdf``       all sheets in one PDF (headless Chrome)
* ``bom.csv``                         flat BOM generated from ``bom.json``
* ``cost-estimate.md``                cost estimate generated from ``bom.json``
* ``arduino-hsm-bom.pdf``             BOM + cost tables (headless Chrome)

Single sources of truth:

* ``hardware/bom.json`` for parts, prices, sources and dates;
* :data:`VERIFIED` (this file) for every pin / signal name printed on the
  schematic.  Each entry quotes the line of ``docs/research/hardware-facts.md``
  that verifies it.  Drawing an unregistered pin name raises an error, so the
  schematic cannot show a pinout that was not checked.  Anything not verified
  is printed with the marker ``TO VERIFY`` and listed in :data:`TO_VERIFY`.

Only the Python standard library is used.  PDF rendering needs Google Chrome
or Chromium (``CHROME=/path`` overrides the lookup), called the same way as
``yubikey-linux/docs/tools/md2pdf.py``.

Usage::

    python3 -B hardware/tools/make_hardware.py            # everything
    python3 -B hardware/tools/make_hardware.py --no-pdf   # SVG/CSV/MD only
    python3 -B hardware/tools/make_hardware.py --out DIR  # write elsewhere
"""

from __future__ import annotations

import argparse
import csv
import html
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

sys.dont_write_bytecode = True

HW_DIR = Path(__file__).resolve().parent.parent
REPO_DIR = HW_DIR.parent
BOM_JSON = HW_DIR / "bom.json"
FACTS_MD = REPO_DIR / "docs" / "research" / "hardware-facts.md"

PROJECT = "arduino-hsm"
REVISION = "0.1"
DATE = "2026-12-22"

# ---------------------------------------------------------------------------
# Verified signal names.  key = text printed on the schematic,
# value = excerpt that must appear verbatim in docs/research/hardware-facts.md.
# tests/hardware/test_bom.py checks both conditions.
# ---------------------------------------------------------------------------
VERIFIED: Dict[str, str] = {
    "D1": "| D1 | PK1 | PWM 5 |",
    "PK1": "| D1 | PK1 | PWM 5 |",
    "+3V3": "`+5V`, `VIN`, `+3V3`, `GND`",
    "GND": "`+5V`, `VIN`, `+3V3`, `GND`",
    "USB-C": "USB-C® — High speed",
    "USB3320C-EZK-TR": "name the part `USB3320C-EZK-TR`",
    "U3": "lists \"U3 USB HS PHY\"",
    "ULPI": "Microchip USB3320C, ULPI",
    "OTG_HS": "runs on the STM32 OTG_HS controller through the ULPI PHY",
    "STM32H747XI": "ST STM32H747XI, dual core",
    "PB7": "[SCH] has PB7 on HD pin 43 and PB6 on HD pin 45",
    "PB6": "[SCH] has PB7 on HD pin 43 and PB6 on HD pin 45",
    "Wire1": "aliased as `I2C_SDA1/I2C_SCL1` → **`Wire1`**",
    "J1-43": "[SCH] has PB7 on HD pin 43 and PB6 on HD pin 45",
    "J1-45": "[SCH] has PB7 on HD pin 43 and PB6 on HD pin 45",
    "PI12": "MCU **PI12**",
    "CRYPTO_EN": "net `CRYPTO_EN` ← MCU **PI12**",
    "U11": "`U11 SE050C2HQ1/Z01SDZ`",
    "SE050C2HQ1/Z01SDZ": "`U11 SE050C2HQ1/Z01SDZ`",
    "0x48": "Schematic note \"I2C Address: 0x48\" (7-bit)",
    "SDA 9": "SDA = pin 9, SCL = pin 10",
    "SCL 10": "SDA = pin 9, SCL = pin 10",
    "ENA 11": "SE050 pin 11 `ENA`",
    "VIN 12": "SE050 VIN (pin 12) and VCC (pin 18) on `+3V1`",
    "VCC 18": "SE050 VIN (pin 12) and VCC (pin 18) on `+3V1`",
    "+3V1": "SE050 VIN (pin 12) and VCC (pin 18) on `+3V1`",
    "RST_N 14": "SE050 pin 14 `ISO_RST` / RST_N is not connected to the MCU",
    "C1, C131": "with 100 nF decoupling (C1, C131)",
    "U16": "`U16 ATECC608A-MAHDA-T`",
    "ATECC608A-MAHDA-T": "`U16 ATECC608A-MAHDA-T`",
    "PMIC (0x08)": "PMIC (0x08)",
    "ANX7625": "the ANX7625 MIPI-to-USB-C/DP bridge",
    "PK5": "[SCH] shows the nets PK5, PK6 and PK7",
    "PK6": "[SCH] shows the nets PK5, PK6 and PK7",
    "PK7": "[SCH] shows the nets PK5, PK6 and PK7",
    "LEDR": "`#define LEDR (23u)`",
    "LEDG": "`#define LEDG (24u)`",
    "LEDB": "`#define LEDB (25u)`",
    "SMLP34RGB2W3": "the LED part `SMLP34RGB2W3`",
    "ABX00042": "| ABX00042 | Portenta H7 |",
    "B3F-1000": "Omron/Aratas B3F-1000",
    "TTP223": "Capacitive touch module TTP223",
    "1591ATCL": "Hammond 1591ATCL",
}

# Items that could not be verified.  Printed on the schematic notes and in
# hardware/README.md (the test checks that README lists every id).
TO_VERIFY: List[Tuple[str, str, str]] = [
    ("TV-01", "SE050C2 (U11) actually populated on your M1 unit",
     "Drive PI12 high, scan Wire1 for 0x48 and read the SE050 version/serial "
     "(facts 1.1: no source says which lots carry it)."),
    ("TV-02", "Edge (MKR-style) pads are 2.54 mm plated through-holes",
     "Inspect the board and measure the pitch with calipers (facts 5: "
     "datasheet drawing is an image)."),
    ("TV-03", "Physical position of the D1, +3V3 and GND pads on the edges",
     "Compare the silkscreen with page 1 of the full pinout PDF (ABX00042-full-"
     "pinout.pdf); probe GND to the USB-C shell with a meter."),
    ("TV-04", "B3F-1000 leg pairing (which two legs are switched)",
     "Continuity meter: legs that read short when released are the same "
     "node; use one leg of each pair."),
    ("TV-05", "TTP223 module output polarity, mode jumpers, 3.3 V operation",
     "SunFounder ST0246 datasheet / silkscreen; measure OUT idle and "
     "touched with a meter at 3.3 V before connecting to D1."),
    ("TV-06", "TTP223 module pin labels (SIG / OUT / I/O) and order",
     "Read the module silkscreen; the schematic uses VCC, GND, OUT."),
    ("TV-07", "Portenta H7 outline 66.04 x 25.4 mm, thickness, component "
     "heights, USB-C / LED / reset positions", "Calipers before printing "
     "the case; datasheet section 7 is an image (values from memory)."),
    ("TV-08", "Fit of M1 + cable plug inside the Hammond 1591ATCL",
     "Check the Hammond drawing for internal dimensions and dry-fit."),
    ("TV-09", "ATECC608A (U16) I2C address", "Bus scan on Wire1; not given in "
     "the sources read."),
    ("TV-10", "ANX7625 (ANALOGX) also listed at 0x48 on I2C1",
     "Confirm the SE050 answers at 0x48 without bus contention (bus scan, "
     "SE050 GetVersion) on your board revision."),
    ("TV-11", "No user button on any board revision", "Inspect the board; "
     "the design does not rely on an on-board button."),
    ("TV-12", "STM32 internal pull-up value / debounce timing",
     "STM32H747 datasheet (not in the sources read); debounce in firmware, "
     "R101/C101 are DNP starting values."),
    ("TV-13", "Arduino Store price EUR 120.80", "Search snippet only, live "
     "page HTTP 429; check https://store.arduino.cc/portenta-h7."),
]


class SchematicError(RuntimeError):
    """Raised when a sheet uses a signal name that is not in VERIFIED."""


# ---------------------------------------------------------------------------
# SVG drawing helpers (units: millimetres, A4 landscape 297 x 210)
# ---------------------------------------------------------------------------
W, H = 297.0, 210.0
FONT = "DejaVu Sans, Liberation Sans, Arial, sans-serif"
MONO = "DejaVu Sans Mono, Liberation Mono, monospace"
INK = "#1a1a1a"
WIRE = "#0b5d1e"
DNP = "#8a8a8a"
WARN = "#b00020"
INFO = "#1f4e9a"


def esc(s: str) -> str:
    return html.escape(s, quote=True)


def text_width(s: str, size: float) -> float:
    """Conservative width estimate for DejaVu Sans (mm)."""
    return len(s) * size * 0.56


def wrap(s: str, size: float, width: float) -> List[str]:
    """Greedy word wrap so that each line fits in ``width`` mm."""
    out: List[str] = []
    line = ""
    for word in s.split():
        cand = (line + " " + word).strip()
        if text_width(cand, size) <= width or not line:
            line = cand
        else:
            out.append(line)
            line = word
    if line:
        out.append(line)
    return out


class Sheet:
    """One schematic sheet rendered as SVG."""

    def __init__(self, number: int, total: int, title: str, subtitle: str = ""):
        self.number = number
        self.total = total
        self.title = title
        self.subtitle = subtitle
        self.parts: List[str] = []
        self.used: List[str] = []

    # -- registry ----------------------------------------------------------
    def sig(self, token: str) -> str:
        """Return ``token`` after checking it is a verified signal name."""
        if token not in VERIFIED:
            raise SchematicError(f"sheet {self.number}: '{token}' is not in VERIFIED")
        self.used.append(token)
        return token

    # -- primitives --------------------------------------------------------
    def add(self, s: str) -> None:
        self.parts.append(s)

    def line(self, x1, y1, x2, y2, color=INK, w=0.3, dash: Optional[str] = None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<line x1="{x1:.2f}" y1="{y1:.2f}" x2="{x2:.2f}" y2="{y2:.2f}" '
                 f'stroke="{color}" stroke-width="{w}"{d}/>')

    def rect(self, x, y, w, h, color=INK, sw=0.35, fill="none", dash=None, rx=0.0):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<rect x="{x:.2f}" y="{y:.2f}" width="{w:.2f}" height="{h:.2f}" rx="{rx}" '
                 f'fill="{fill}" stroke="{color}" stroke-width="{sw}"{d}/>')

    def text(self, x, y, s, size=2.5, anchor="start", color=INK, weight="normal",
             family=FONT, rotate: Optional[float] = None, italic=False):
        tr = f' transform="rotate({rotate} {x:.2f} {y:.2f})"' if rotate is not None else ""
        st = ' font-style="italic"' if italic else ""
        self.add(f'<text x="{x:.2f}" y="{y:.2f}" font-family="{family}" font-size="{size}" '
                 f'text-anchor="{anchor}" fill="{color}" font-weight="{weight}"{st}{tr}>'
                 f'{esc(s)}</text>')

    def wire(self, *pts: Tuple[float, float], color=WIRE, w=0.35, dash=None):
        p = " ".join(f"{x:.2f},{y:.2f}" for x, y in pts)
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<polyline points="{p}" fill="none" stroke="{color}" stroke-width="{w}" '
                 f'stroke-linejoin="round"{d}/>')

    def junction(self, x, y, color=WIRE):
        self.add(f'<circle cx="{x:.2f}" cy="{y:.2f}" r="0.8" fill="{color}"/>')

    def noconnect(self, x, y):
        self.line(x - 1.2, y - 1.2, x + 1.2, y + 1.2, WARN, 0.35)
        self.line(x - 1.2, y + 1.2, x + 1.2, y - 1.2, WARN, 0.35)

    # -- schematic symbols -------------------------------------------------
    def pin(self, x, y, side, name, num: Optional[str] = None, length=6.0,
            tokens: Sequence[str] = (), color=INK, size=2.2):
        """Pin stub on a box edge at (x, y). side: 'L' or 'R'.

        Every entry of ``tokens`` must be verified; ``name`` should only be
        composed of them (or carry 'TO VERIFY').  Returns the free end.
        """
        for t in tokens:
            self.sig(t)
        ex = x - length if side == "L" else x + length
        self.line(x, y, ex, y, color, 0.35)
        if side == "L":
            self.text(x + 1.3, y + size * 0.36, name, size, "start", color)
        else:
            self.text(x - 1.3, y + size * 0.36, name, size, "end", color)
        if num:
            self.text((x + ex) / 2, y - 0.9, num, 1.8, "middle", color)
        return ex, y

    def gnd(self, x, y, color=WIRE):
        """Ground symbol whose connection point is (x, y)."""
        self.sig("GND")
        self.line(x, y, x, y + 2.0, color, 0.35)
        for i, hw in enumerate((2.6, 1.7, 0.8)):
            self.line(x - hw, y + 2.0 + i * 0.8, x + hw, y + 2.0 + i * 0.8, color, 0.35)

    def power(self, x, y, net, color=WIRE):
        """Power-rail symbol (bar + name) whose connection point is (x, y)."""
        self.sig(net)
        self.line(x, y, x, y - 2.5, color, 0.35)
        self.line(x - 2.2, y - 2.5, x + 2.2, y - 2.5, color, 0.5)
        self.text(x, y - 3.5, net, 2.2, "middle", color, "bold")

    def netlabel(self, x, y, name, color=INFO, above=True, anchor="start"):
        yy = y - 0.9 if above else y + 2.8
        self.text(x, yy, name, 2.1, anchor, color, "bold")

    def resistor_v(self, x, y1, y2, color=INK, dash=None):
        """Vertical resistor between (x,y1) and (x,y2), IEC box body."""
        mid = (y1 + y2) / 2
        self.line(x, y1, x, mid - 4, color, 0.35, dash)
        self.rect(x - 1.4, mid - 4, 2.8, 8, color, 0.35, dash=dash)
        self.line(x, mid + 4, x, y2, color, 0.35, dash)

    def capacitor_v(self, x, y1, y2, color=INK, dash=None):
        mid = (y1 + y2) / 2
        self.line(x, y1, x, mid - 0.8, color, 0.35, dash)
        self.line(x - 2.5, mid - 0.8, x + 2.5, mid - 0.8, color, 0.6)
        self.line(x - 2.5, mid + 0.8, x + 2.5, mid + 0.8, color, 0.6)
        self.line(x, mid + 0.8, x, y2, color, 0.35, dash)

    def pushbutton_v(self, x, y1, y2, color=INK):
        """Normally-open push button, vertical, terminals at y1 and y2."""
        mid = (y1 + y2) / 2
        a, b = mid - 3.5, mid + 3.5
        self.line(x, y1, x, a, color, 0.35)
        self.line(x, b, x, y2, color, 0.35)
        self.add(f'<circle cx="{x:.2f}" cy="{a:.2f}" r="0.6" fill="white" stroke="{color}" stroke-width="0.3"/>')
        self.add(f'<circle cx="{x:.2f}" cy="{b:.2f}" r="0.6" fill="white" stroke="{color}" stroke-width="0.3"/>')
        # moving contact (bar) and plunger
        self.line(x - 3.2, a - 1.0, x - 3.2, b + 1.0, color, 0.45)
        self.line(x - 3.2, mid, x - 6.0, mid, color, 0.35)
        self.line(x - 6.0, mid - 1.2, x - 6.0, mid + 1.2, color, 0.45)

    # -- frame -------------------------------------------------------------
    def frame(self):
        self.rect(5, 5, W - 10, H - 10, INK, 0.5)
        self.rect(10, 10, W - 20, H - 20, INK, 0.35)
        cols = 6
        cw = (W - 20) / cols
        for i in range(cols):
            cx = 10 + cw * i
            if i:
                self.line(cx, 5, cx, 10, INK, 0.25)
                self.line(cx, H - 10, cx, H - 5, INK, 0.25)
            self.text(cx + cw / 2, 8.6, str(i + 1), 2.2, "middle")
            self.text(cx + cw / 2, H - 6.4, str(i + 1), 2.2, "middle")
        rows = "ABCD"
        rh = (H - 20) / len(rows)
        for j, r in enumerate(rows):
            ry = 10 + rh * j
            if j:
                self.line(5, ry, 10, ry, INK, 0.25)
                self.line(W - 10, ry, W - 5, ry, INK, 0.25)
            self.text(7.5, ry + rh / 2 + 0.8, r, 2.2, "middle")
            self.text(W - 7.5, ry + rh / 2 + 0.8, r, 2.2, "middle")

    def title_block(self):
        x, y, w, h = 187.0, 170.0, 100.0, 30.0
        self.rect(x, y, w, h, INK, 0.45, fill="white")
        self.line(x, y + 9, x + w, y + 9, INK, 0.3)
        self.line(x, y + 18, x + w, y + 18, INK, 0.3)
        self.line(x, y + 24, x + w, y + 24, INK, 0.3)
        self.line(x + 33, y + 18, x + 33, y + 24, INK, 0.3)
        self.line(x + 66, y + 18, x + 66, y + 24, INK, 0.3)
        self.text(x + 2, y + 3.2, "PROJECT", 1.6, color="#555")
        self.text(x + 2, y + 7.6, f"{PROJECT} - USB security key / HSM", 3.0, weight="bold")
        self.text(x + 2, y + 12.2, "SHEET TITLE", 1.6, color="#555")
        self.text(x + 2, y + 16.4, self.title, 2.9, weight="bold")
        self.text(x + 2, y + 20.4, "REV", 1.6, color="#555")
        self.text(x + 2, y + 23.2, REVISION, 2.4, weight="bold")
        self.text(x + 35, y + 20.4, "DATE", 1.6, color="#555")
        self.text(x + 35, y + 23.2, DATE, 2.4, weight="bold")
        self.text(x + 68, y + 20.4, "SHEET", 1.6, color="#555")
        self.text(x + 68, y + 23.2, f"{self.number} of {self.total}", 2.4, weight="bold")
        self.text(x + 2, y + 27.8, "Generated by hardware/tools/make_hardware.py - MIT license",
                  1.8, color="#333")

    def notes_box(self, x, y, w, h, title, lines: Sequence[Tuple[str, str]], size=2.0):
        """Box with a title and paragraphs. lines = (color, text) pairs.

        ``h`` is the space available: the box is shrunk to its content and
        a SchematicError is raised if the content does not fit.
        """
        body: List[Tuple[float, str, str]] = []
        cy = y + 8.5
        for color, para in lines:
            for ln in wrap(para, size, w - 4):
                body.append((cy, color, ln))
                cy += size * 1.3
            cy += size * 0.35
        used = cy - y - size * 0.6
        if used > h:
            raise SchematicError(f"sheet {self.number}: notes box '{title}' overflows")
        self.rect(x, y, w, used, INK, 0.35, fill="white")
        self.text(x + 2, y + 4.2, title, 2.4, weight="bold")
        for by, color, ln in body:
            self.text(x + 2, by, ln, size, color=color)

    def svg(self) -> str:
        head = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}mm" height="{H}mm" '
                f'viewBox="0 0 {W} {H}">')
        body = "\n".join(self.parts)
        return f'{head}\n<rect width="{W}" height="{H}" fill="white"/>\n{body}\n</svg>\n'


# ---------------------------------------------------------------------------
# Shared symbol: the Portenta module M1 seen from the user side
# ---------------------------------------------------------------------------
def module_m1(s: Sheet, x=40.0, y=45.0, w=65.0, h=75.0) -> Dict[str, Tuple[float, float]]:
    """Draw M1 (Portenta H7). Returns pin end points: USB, D1, 3V3, GND."""
    s.text(x, y - 6, "M1", 2.8, weight="bold")
    s.text(x, y - 2, f"Arduino Portenta H7 {s.sig('ABX00042')}", 2.4)
    s.rect(x, y, w, h, INK, 0.5, fill="#fbfbf4")
    pins: Dict[str, Tuple[float, float]] = {}
    pins["USB"] = s.pin(x, y + 40, "L", "USB-C (USB 2.0 device)", tokens=["USB-C"])
    pins["D1"] = s.pin(x + w, y + 15, "R", "D1 / PK1", "edge hdr", tokens=["D1", "PK1"])
    pins["3V3"] = s.pin(x + w, y + 30, "R", "+3V3", "edge hdr", tokens=["+3V3"])
    pins["GND"] = s.pin(x + w, y + 65, "R", "GND", "edge hdr", tokens=["GND"])
    cx = x + w / 2 - 6
    s.text(cx, y + 44, s.sig("STM32H747XI"), 2.3, "middle", weight="bold")
    s.text(cx, y + 48.5, "+ SE050C2 (U11) on Wire1", 2.0, "middle")
    s.text(cx, y + 52.5, "on-module blocks: sheet 4", 2.0, "middle", INFO, italic=True)
    s.text(x + w - 1.3, y + 19.5, "INPUT_PULLUP", 1.8, "end", INFO, italic=True)
    s.text(x + w - 1.3, y + 34.5, "pad position TO VERIFY (TV-03)", 1.6, "end", WARN)
    return pins


def host_port(s: Sheet, end: Tuple[float, float]) -> None:
    """Off-sheet connector arrow to the host computer, via cable W1."""
    x, y = end
    s.wire((x, y), (x - 8, y))
    xa = x - 8
    s.add(f'<polygon points="{xa:.2f},{y - 2.2:.2f} {xa - 6:.2f},{y - 2.2:.2f} {xa - 8:.2f},{y:.2f} '
          f'{xa - 6:.2f},{y + 2.2:.2f} {xa:.2f},{y + 2.2:.2f}" fill="white" stroke="{INK}" stroke-width="0.35"/>')
    s.text(xa - 4, y + 6, "HOST", 2.2, "middle", weight="bold")
    s.text(xa - 4, y + 9, "via W1", 1.8, "middle")


# ---------------------------------------------------------------------------
# Sheets
# ---------------------------------------------------------------------------
def sheet_block(n: int, total: int) -> Sheet:
    s = Sheet(n, total, "Block diagram")
    s.frame()
    s.text(14, 17, "arduino-hsm v0.1 - system block diagram (module level, no custom PCB)", 3.4,
           weight="bold")

    def box(x, y, w, h, title, lines=(), color=INK, fill="white", dash=None, tsize=2.4):
        s.rect(x, y, w, h, color, 0.45, fill=fill, dash=dash, rx=1.0)
        s.text(x + w / 2, y + 4.5, title, tsize, "middle", color, "bold")
        for i, ln in enumerate(lines):
            s.text(x + w / 2, y + 8.5 + i * 3.2, ln, 2.0, "middle", color)

    def arrow(x1, y1, x2, y2, label="", color=WIRE, both=True, lx=None, ly=None, anchor="middle"):
        s.line(x1, y1, x2, y2, color, 0.45)
        for (ax, ay, bx, by) in ([(x2, y2, x1, y1), (x1, y1, x2, y2)] if both else [(x2, y2, x1, y1)]):
            # arrow head at (ax, ay) pointing away from (bx, by)
            import math
            ang = math.atan2(ay - by, ax - bx)
            p1 = (ax - 2.2 * math.cos(ang - 0.4), ay - 2.2 * math.sin(ang - 0.4))
            p2 = (ax - 2.2 * math.cos(ang + 0.4), ay - 2.2 * math.sin(ang + 0.4))
            s.add(f'<polygon points="{ax:.2f},{ay:.2f} {p1[0]:.2f},{p1[1]:.2f} {p2[0]:.2f},{p2[1]:.2f}" '
                  f'fill="{color}"/>')
        if label:
            s.text(lx if lx is not None else (x1 + x2) / 2, ly if ly is not None else (y1 + y2) / 2 - 1.5,
                   label, 2.0, anchor, color)

    # Host
    box(14, 40, 52, 52, "Host computer", [
        "Linux / Windows / macOS", "", "FIDO HID (CTAP2, U2F)",
        "CCID: OATH, OpenPGP,", "PIV, Management",
        "HID keyboard (OTP)", "CDC-ACM (always present,", "Arduino core)"])
    s.text(40, 98, "W1: USB-A/C to USB-C cable", 2.0, "middle")

    # Module outline
    s.rect(84, 26, 192, 128, INFO, 0.5, dash="2.5,1.5", rx=1.5)
    s.text(87, 31, f"M1  Arduino Portenta H7 {s.sig('ABX00042')} (on-module, informational)", 2.6,
           color=INFO, weight="bold")

    box(90, 54, 22, 22, s.sig("USB-C"), ["connector"])
    box(120, 54, 28, 22, f"{s.sig('U3')} USB PHY", [s.sig("USB3320C-EZK-TR"), "USB HS"])
    box(160, 40, 44, 62, s.sig("STM32H747XI"), [
        "Cortex-M7 480 MHz:", "arduino-hsm firmware", "", "2 MB flash, 1 MB RAM",
        "Cortex-M4: unused", "", "Protocols: CTAPHID,", "CCID APDU dispatch,", "PIN logic, storage"])
    box(118, 88, 32, 18, "Ext. memories", ["16 MB QSPI flash", "8 MB SDRAM"], tsize=2.2)
    box(220, 36, 50, 22, f"{s.sig('U11')} SE050C2", [f"I2C {s.sig('0x48')}, keys + crypto",
                                                     "EAL6+ secure element"], color=INK, fill="#eef6ee")
    box(220, 64, 50, 16, f"{s.sig('U16')} ATECC608A", ["shared bus, not used"], tsize=2.2)
    box(220, 85, 50, 16, "PMIC / ANX7625", ["shared bus, not used"], tsize=2.2)
    box(220, 108, 50, 18, "RGB LED", [f"{s.sig('SMLP34RGB2W3')}", "active low"], tsize=2.2)

    arrow(66, 66, 90, 66, "USB 2.0", lx=78, ly=63.5)
    arrow(112, 65, 120, 65)
    arrow(148, 65, 160, 65, s.sig("ULPI"), lx=154, ly=62)
    arrow(204, 45, 220, 45, f"{s.sig('Wire1')} I2C1", lx=212, ly=42.5)
    s.line(216, 45, 216, 93, WIRE, 0.45)
    arrow(216, 72, 220, 72)
    arrow(216, 93, 220, 93)
    s.junction(216, 45)
    s.junction(216, 72)
    arrow(204, 54, 220, 54, "", both=False)
    s.text(205, 52.5, f"ENA {s.sig('PI12')}", 1.7, color=WIRE)
    s.line(204, 98, 212, 98, WIRE, 0.45)
    s.line(212, 98, 212, 117, WIRE, 0.45)
    arrow(212, 117, 220, 117, "", both=False)
    s.text(205, 96.5, f"{s.sig('PK5')}/{s.sig('PK6')}/{s.sig('PK7')}", 1.7, color=WIRE)
    arrow(160, 97, 150, 97)

    # External user-presence input
    box(118, 160, 60, 24, "User presence (external)", [
        f"A: SW101 {s.sig('B3F-1000')} to {s.sig('GND')}",
        f"B: U201 {s.sig('TTP223')} module"], color=INK, fill="#fff6e6")
    arrow(172, 160, 172, 102, "", both=False)
    s.text(174, 140, f"{s.sig('D1')} / {s.sig('PK1')}", 2.1, color=WIRE, weight="bold")

    s.notes_box(14, 108, 64, 34, "Legend", [
        (INFO, "Dashed blue: already on the Portenta H7 module; nothing to wire."),
        (INK, "Orange box: the only parts the user adds (sheet 2 or sheet 3)."),
        (INK, f"Enclosure: E1 Hammond {s.sig('1591ATCL')} or E2 3D-printed case "
              "(hardware/enclosure)."),
        (WARN, "TO VERIFY: SE050C2 presence on your unit (TV-01)."),
    ])
    s.title_block()
    return s


def sheet_variant_a(n: int, total: int) -> Sheet:
    s = Sheet(n, total, "Variant A - tactile switch")
    s.frame()
    s.text(14, 17, "Variant A: user-presence push button on D1 (PK1), MCU internal pull-up", 3.4,
           weight="bold")
    p = module_m1(s)
    host_port(s, p["USB"])

    yd = p["D1"][1]
    # D1 net, USER_PRESENCE
    s.wire(p["D1"], (205, yd))
    s.netlabel(p["D1"][0] + 3, yd, "USER_PRESENCE")
    # R101 (DNP) to +3V3
    xr = 140
    s.junction(xr, yd, DNP)
    s.resistor_v(xr, yd - 24, yd, DNP, dash="1,0.8")
    s.power(xr, yd - 24, "+3V3", DNP)
    s.text(xr + 3, yd - 14, "R101", 2.2, color=DNP, weight="bold")
    s.text(xr + 3, yd - 11, "10k  DNP", 2.0, color=DNP)
    # SW101 to GND
    xs = 170
    s.junction(xs, yd)
    s.pushbutton_v(xs, yd, yd + 30)
    s.gnd(xs, yd + 30)
    s.text(xs + 3, yd + 13, "SW101", 2.4, weight="bold")
    s.text(xs + 3, yd + 16.2, s.sig("B3F-1000"), 2.0)
    s.text(xs + 3, yd + 19.2, "6x6 mm, NO", 2.0)
    s.text(xs + 3, yd + 22.2, "legs: TV-04", 1.8, color=WARN)
    # C101 (DNP) to GND
    xc = 205
    s.capacitor_v(xc, yd, yd + 30, DNP, dash="1,0.8")
    s.gnd(xc, yd + 30, DNP)
    s.text(xc + 4, yd + 14, "C101", 2.2, color=DNP, weight="bold")
    s.text(xc + 4, yd + 17, "100n  DNP", 2.0, color=DNP)
    # +3V3 pin of M1: only feeds R101 (DNP) -> show rail symbol
    x3, y3 = p["3V3"]
    s.wire((x3, y3), (x3 + 6, y3), (x3 + 6, y3 - 3))
    s.power(x3 + 6, y3 - 3, "+3V3")
    # GND pin of M1
    xg, yg = p["GND"]
    s.wire((xg, yg), (xg + 6, yg))
    s.gnd(xg + 6, yg)

    s.notes_box(224, 30, 58, 62, "Logic", [
        (INK, "Released: D1 pulled HIGH by the MCU internal pull-up."),
        (INK, "Pressed: D1 shorted to GND, reads LOW (active low)."),
        (INFO, "Firmware: pinMode(D1, INPUT_PULLUP); debounce in software."),
        (DNP, "Grey dashed = DNP footprints (R101, C101), not fitted in v0.1."),
    ])
    s.notes_box(12, 133, 172, 65, "Notes and TO VERIFY items for this sheet", [
        (INK, "1. Only SW101 and two wires are added; everything else is on M1. "
              "Solder short wires (< 10 cm) from the switch to the D1 and GND edge pads."),
        (INK, "2. Pin names come from the Portenta H7 full pinout (13/11/2024) and "
              "ArduinoCore-mbed variant.cpp: D1 = PK1 (PWM 5), not used by Vision/LoRa "
              "shields (see docs/research/hardware-facts.md 5)."),
        (INK, "3. Electrical limit: 20 mA per I/O, 3.3 V logic. A switch to GND with "
              "the internal pull-up draws only the pull-up current."),
        (WARN, "TO VERIFY TV-02: edge pads are 2.54 mm plated through-holes. "
               "TV-03: physical position of D1 / +3V3 / GND pads (silkscreen vs pinout PDF)."),
        (WARN, "TO VERIFY TV-04: B3F-1000 leg pairing (continuity meter). "
               "TV-12: pull-up value and debounce time (R101/C101 are starting values only)."),
    ])
    s.title_block()
    return s


def sheet_variant_b(n: int, total: int) -> Sheet:
    s = Sheet(n, total, "Variant B - capacitive touch")
    s.frame()
    s.text(14, 17, "Variant B: TTP223 capacitive touch module on D1 (PK1) - replaces SW101", 3.4,
           weight="bold")
    p = module_m1(s)
    host_port(s, p["USB"])

    ux, uy, uw, uh = 160.0, 50.0, 40.0, 45.0
    s.text(ux, uy - 6, "U201", 2.8, weight="bold")
    s.text(ux, uy - 2, f"{s.sig('TTP223')} module (SunFounder ST0246)", 2.2)
    s.rect(ux, uy, uw, uh, INK, 0.5, fill="#fff6e6")
    po = s.pin(ux, p["D1"][1], "L", "OUT", tokens=[])
    pv = s.pin(ux, p["3V3"][1], "L", "VCC", tokens=[])
    pg = s.pin(ux, uy + 38, "L", "GND", tokens=["GND"])
    s.text(ux + uw - 1.5, uy + 18, "pin labels", 1.8, "end", WARN)
    s.text(ux + uw - 1.5, uy + 21, "TO VERIFY", 1.8, "end", WARN, "bold")
    s.text(ux + uw - 1.5, uy + 24, "(TV-06)", 1.8, "end", WARN)
    s.text(ux + uw / 2, uy + 31, "touch pad", 2.0, "middle", INFO, italic=True)

    s.wire(p["D1"], po)
    s.netlabel(p["D1"][0] + 2, p["D1"][1], "USER_PRESENCE")
    s.wire(p["3V3"], pv)
    s.netlabel(p["3V3"][0] + 2, p["3V3"][1], "+3V3")
    s.wire(pg, (pg[0] - 8, pg[1]))
    s.gnd(pg[0] - 8, pg[1])
    xg, yg = p["GND"]
    s.wire((xg, yg), (xg + 6, yg))
    s.gnd(xg + 6, yg)

    s.notes_box(213, 30, 70, 70, "Logic (TO VERIFY TV-05)", [
        (WARN, "Output polarity depends on the module: many TTP223 boards are "
               "active-high push-pull by default, with solder jumpers for "
               "active-low and toggle mode. NOT verified for ST0246."),
        (INK, "Before connecting OUT to D1: power the module from +3V3, measure OUT "
              "idle and touched with a meter."),
        (INFO, "Firmware: select the measured polarity (build option); do not enable "
               "toggle mode (touch must be momentary)."),
    ])
    s.notes_box(12, 133, 172, 65, "Notes and TO VERIFY items for this sheet", [
        (INK, "1. U201 replaces SW101 on the same net USER_PRESENCE (D1 / PK1); fit "
              "only one of them. M1 side is identical to sheet 2."),
        (INK, "2. Supply from the module +3V3 edge pad so the OUT level never exceeds "
              "the 3.3 V MCU logic level."),
        (WARN, "TO VERIFY TV-05: module output polarity, mode jumpers and operation "
               "at 3.3 V (SunFounder ST0246 documentation)."),
        (WARN, "TO VERIFY TV-06: module pin labels (SIG / OUT / I/O) and order on "
               "the silkscreen. TV-02 / TV-03: edge pads and their positions."),
    ])
    s.title_block()
    return s


def sheet_on_module(n: int, total: int) -> Sheet:
    s = Sheet(n, total, "On-module reference")
    s.frame()
    s.text(14, 17, "Inside M1 (informational): blocks already on the Portenta H7 - do not wire", 3.4,
           weight="bold")
    s.rect(12, 22, 273, 108, INFO, 0.45, dash="2.5,1.5", rx=1.5)
    s.text(15, 27, f"M1 {s.sig('ABX00042')} internal - per schematic SL-ABX00042 V4.10 and "
                   "ArduinoCore-mbed (see hardware-facts.md 1-2)", 2.2, color=INFO, italic=True)

    # MCU
    mx, my, mw, mh = 95.0, 36.0, 50.0, 90.0
    s.text(mx, my - 2, s.sig("STM32H747XI"), 2.6, weight="bold")
    s.rect(mx, my, mw, mh, INK, 0.5, fill="#fbfbf4")
    sda = s.pin(mx + mw, 45, "R", "PB7", tokens=["PB7"])
    scl = s.pin(mx + mw, 52, "R", "PB6", tokens=["PB6"])
    ena = s.pin(mx + mw, 62, "R", "PI12", tokens=["PI12"])
    lr = s.pin(mx + mw, 104, "R", "PK5", tokens=["PK5"])
    lg = s.pin(mx + mw, 111, "R", "PK6", tokens=["PK6"])
    lb = s.pin(mx + mw, 118, "R", "PK7", tokens=["PK7"])
    ul = s.pin(mx, 66, "L", "ULPI (OTG_HS)", tokens=["ULPI", "OTG_HS"])
    d1 = s.pin(mx, 104, "L", "PK1", tokens=["PK1"])
    s.text(mx + mw / 2, 80, "Cortex-M7 + M4", 2.0, "middle")
    s.text(mx + mw / 2, 84, "Wire1 = I2C1, 400 kHz", 2.0, "middle")
    s.text(mx + mw / 2, 88, f"HD {s.sig('J1-43')} = PB7", 1.9, "middle")
    s.text(mx + mw / 2, 91.5, f"HD {s.sig('J1-45')} = PB6", 1.9, "middle")

    # USB chain
    s.text(55, 56, s.sig("U3"), 2.6, weight="bold")
    s.text(55, 59.5, s.sig("USB3320C-EZK-TR"), 1.9)
    s.rect(55, 61, 25, 12, INK, 0.45, fill="white")
    s.text(67.5, 68.5, "USB HS PHY", 2.0, "middle")
    s.wire(ul, (80, 66))
    s.netlabel(81.5, 66, "ULPI bus", INFO)
    s.rect(18, 61, 22, 12, INK, 0.45, fill="white")
    s.text(29, 66, s.sig("USB-C"), 2.4, "middle", weight="bold")
    s.text(29, 70, "to host", 1.9, "middle")
    s.wire((40, 67), (55, 67))
    s.netlabel(42, 67, "D+/D-", INFO)

    # D1 input
    s.wire(d1, (70, 104))
    s.netlabel(71, 104, "USER_PRESENCE", INFO, anchor="start")
    s.text(57, 109, "edge D1 -> sheet 2 / 3", 1.9, color=INFO, italic=True)

    # SE050C2
    ux, uy, uw, uh = 205.0, 38.0, 40.0, 30.0
    s.text(ux, uy - 5.5, f"{s.sig('U11')}  {s.sig('SE050C2HQ1/Z01SDZ')}", 2.4, weight="bold")
    s.text(ux, uy - 2, f"I2C address {s.sig('0x48')} (7-bit)", 2.0)
    s.rect(ux, uy, uw, uh, INK, 0.5, fill="#eef6ee")
    a = s.pin(ux, 45, "L", "SDA", "9", tokens=["SDA 9"])
    b = s.pin(ux, 52, "L", "SCL", "10", tokens=["SCL 10"])
    c = s.pin(ux, 62, "L", "ENA", "11", tokens=["ENA 11"])
    v1 = s.pin(ux + uw, 45, "R", "VIN", "12", tokens=["VIN 12"])
    v2 = s.pin(ux + uw, 52, "R", "VCC", "18", tokens=["VCC 18"])
    r = s.pin(ux + uw, 62, "R", "RST_N", "14", tokens=["RST_N 14"])
    s.noconnect(*r)
    s.text(r[0] - 4, r[1] + 9, "RST_N: NC (no effect, I2C only)", 1.7, "end", color=WARN)
    s.wire(sda, a)
    s.wire(scl, b)
    s.wire(ena, c)
    s.netlabel(sda[0] + 14, 45, "I2C1_SDA")
    s.netlabel(scl[0] + 14, 52, "I2C1_SCL")
    s.netlabel(ena[0] + 14, 62, s.sig("CRYPTO_EN"))
    s.wire(v1, (v1[0] + 5, 45))
    s.wire(v2, (v1[0] + 5, 52), (v1[0] + 5, 41))
    s.junction(v1[0] + 5, 45)
    s.power(v1[0] + 5, 41, "+3V1")
    s.text(ux + uw / 2, uy + uh - 2, f"{s.sig('C1, C131')}: 100 nF on {s.sig('+3V1')}", 1.7, "middle")

    # U16 ATECC608A + other devices on I2C1
    s.text(ux, 81, f"{s.sig('U16')}  {s.sig('ATECC608A-MAHDA-T')}", 2.2, weight="bold")
    s.rect(ux, 83, uw, 14, INK, 0.45, fill="white")
    p1 = s.pin(ux, 87, "L", "SDA", tokens=[])
    p2 = s.pin(ux, 93, "L", "SCL", tokens=[])
    s.netlabel(p1[0] - 1, 87, "I2C1_SDA", anchor="end")
    s.netlabel(p2[0] - 1, 93, "I2C1_SCL", anchor="end")
    s.text(ux + uw - 1, 95.5, "addr TV-09", 1.7, "end", WARN)

    s.notes_box(250, 72, 33, 56, "Also on I2C1", [
        (INK, f"{s.sig('PMIC (0x08)')}"),
        (INK, f"{s.sig('ANX7625')} (ANALOGX): 0x54, 0x58, 0x70, 0x72, 0x7A, 0x7E, 0x48"),
        (WARN, "0x48 overlap with U11: TO VERIFY (TV-10)"),
    ], size=1.8)

    # LED
    lx, ly = 182.0, 100.0
    s.wire(lr, (lx, 104))
    s.wire(lg, (lx, 111))
    s.wire(lb, (lx, 118))
    s.netlabel(lr[0] + 1, 104, s.sig("LEDR"))
    s.netlabel(lg[0] + 1, 111, s.sig("LEDG"))
    s.netlabel(lb[0] + 1, 118, s.sig("LEDB"))
    s.rect(lx, ly, 30, 22, INK, 0.45, fill="white")
    s.text(lx + 15, ly + 5, "RGB LED", 2.2, "middle", weight="bold")
    s.text(lx + 15, ly + 9, s.sig("SMLP34RGB2W3"), 1.9, "middle")
    s.text(lx + 15, ly + 13, "active low:", 1.9, "middle", INFO)
    s.text(lx + 15, ly + 16.5, "HIGH = off", 1.9, "middle", INFO)

    s.notes_box(12, 133, 172, 65, "Notes (sources: docs/research/hardware-facts.md 1.3-1.5, 2)", [
        (INK, "1. Firmware drives ENA (PI12, net CRYPTO_EN) HIGH before talking to U11; "
              "LOW = Deep Power-down (no state retention). RST_N has no effect with "
              "I2C only, so a power cycle of the SE050 is done through ENA."),
        (INK, "2. The Arduino_SE05X library uses Wire1 at 400 kHz and the 8-bit form "
              "0x90 of address 0x48. Pin numbers 9/10/11/12/14/18 are the U11 package "
              "pins from schematic V4.10 sheet 5."),
        (INK, "3. USB: OTG_HS through the ULPI PHY U3 to the USB-C connector. HS vs FS "
              "enumeration is not verified and does not matter for HID/CCID traffic."),
        (WARN, "TO VERIFY TV-01 (U11 populated), TV-09 (U16 address), TV-10 (0x48 "
               "shared with ANX7625), TV-11 (no user button on any revision)."),
    ])
    s.title_block()
    return s


def build_sheets() -> List[Sheet]:
    makers = [sheet_block, sheet_variant_a, sheet_variant_b, sheet_on_module]
    total = len(makers)
    return [m(i + 1, total) for i, m in enumerate(makers)]


SHEET_FILES = ["sheet-1-block-diagram.svg", "sheet-2-variant-a-switch.svg",
               "sheet-3-variant-b-touch.svg", "sheet-4-on-module.svg"]


# ---------------------------------------------------------------------------
# BOM
# ---------------------------------------------------------------------------
CSV_FIELDS = ["ref", "qty", "unit", "category", "description", "manufacturer", "mpn",
              "supplier", "supplier_pn", "unit_price_excl_vat", "unit_price_incl_vat",
              "ext_price_excl_vat", "ext_price_incl_vat", "price_source", "price_date",
              "notes"]


def load_bom(path: Path = BOM_JSON) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def ext(item: dict, key: str) -> Optional[float]:
    v = item.get(key)
    if v is None:
        return None
    return float(item["qty"]) * float(v)


def fmt(v: Optional[float]) -> str:
    return "" if v is None else f"{v:.2f}"


def bom_csv(bom: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(CSV_FIELDS)
    for it in bom["items"]:
        row = dict(it)
        row.setdefault("unit", "pcs")
        row["unit_price_excl_vat"] = fmt(it.get("unit_price_excl_vat"))
        row["unit_price_incl_vat"] = fmt(it.get("unit_price_incl_vat"))
        row["ext_price_excl_vat"] = fmt(ext(it, "unit_price_excl_vat"))
        row["ext_price_incl_vat"] = fmt(ext(it, "unit_price_incl_vat"))
        w.writerow([row.get(k, "") for k in CSV_FIELDS])
    return buf.getvalue()


def _sum(items: Sequence[dict]) -> Tuple[float, float]:
    ex = sum(ext(i, "unit_price_excl_vat") or 0.0 for i in items)
    inc = sum(ext(i, "unit_price_incl_vat") or 0.0 for i in items)
    return round(ex, 2), round(inc, 2)


def totals(bom: dict) -> Dict[str, Tuple[float, float]]:
    """Scenario totals (excl. VAT, incl. VAT), rounded to cents."""
    items = bom["items"]
    by = {i["ref"]: i for i in items}
    req = [i for i in items if i["category"] == "required"]
    varb = [i for i in items if i["category"] == "variant-b"]
    replaced = {i.get("replaces") for i in varb}
    req_b = [i for i in req if i["ref"] not in replaced] + varb
    acc = [i for i in items if i["category"] == "accessory"]
    return {
        "A: prototype, tactile switch (required)": _sum(req),
        "B: prototype, capacitive touch": _sum(req_b),
        "A + cable W1 + Hammond box E1": _sum(req + acc + [by["E1"]]),
        "A + cable W1 + 3D-printed case E2": _sum(req + acc + [by["E2"]]),
        "B + cable W1 + Hammond box E1": _sum(req_b + acc + [by["E1"]]),
    }


def unit_cost_at(bom: dict, qty: int) -> float:
    """Per-unit cost (excl. VAT) of the required items at an order quantity."""
    total = 0.0
    for it in bom["items"]:
        if it["category"] != "required":
            continue
        breaks = {int(k): float(v) for k, v in it.get("price_breaks_excl_vat", {}).items()}
        best = max(b for b in breaks if b <= qty)
        total += breaks[best] * float(it["qty"])
    return round(total, 2)


def cost_markdown(bom: dict) -> str:
    t = totals(bom)
    L: List[str] = []
    L.append("<!-- GENERATED by hardware/tools/make_hardware.py from hardware/bom.json. "
             "Do not edit; edit bom.json and run `make hardware`. -->")
    L.append("")
    L.append("# arduino-hsm cost estimate")
    L.append("")
    L.append(f"Revision {bom['revision']}, prices consulted on **{bom['date']}**, in "
             f"{bom['currency']}. {bom['vat_note']} **{bom['shipping_note']}**")
    L.append("")
    L.append("## Prototype unit cost")
    L.append("")
    L.append("| Scenario | Excl. VAT | Incl. VAT |")
    L.append("|---|---:|---:|")
    for k, (ex, inc) in t.items():
        L.append(f"| {k} | {ex:.2f} | {inc:.2f} |")
    L.append("")
    L.append("The Portenta H7 is about 99 % of the electronics cost. The secure element "
             "SE050C2 is on the module, so no separate part is bought for it.")
    L.append("")
    L.append("## Items")
    L.append("")
    L.append("| Ref | Qty | Category | Part | Supplier (P/N) | Unit excl. | Unit incl. | Source |")
    L.append("|---|---:|---|---|---|---:|---:|---|")
    for it in bom["items"]:
        qty = f"{it['qty']:g} {it.get('unit', '')}".strip()
        src = f"[{it['supplier']}]({it['price_source']}), {it['price_date']}" if it["price_source"] else "not priced (DNP)"
        L.append(f"| {it['ref']} | {qty} | {it['category']} | {it['manufacturer']} {it['mpn']} | "
                 f"{it['supplier']} {it['supplier_pn']} | {fmt(it.get('unit_price_excl_vat'))} | "
                 f"{fmt(it.get('unit_price_incl_vat'))} | {src} |")
    L.append("")
    L.append("## Quantity breaks (required items, excl. VAT, per unit)")
    L.append("")
    L.append("Using the DigiKey FR price breaks of M1 and SW101 on the date above:")
    L.append("")
    L.append("| Order quantity | Per-unit cost excl. VAT |")
    L.append("|---:|---:|")
    for q in (1, 10, 25):
        L.append(f"| {q} | {unit_cost_at(bom, q):.2f} |")
    L.append("")
    L.append("M1 also has a 50-unit break (EUR 98.12); SW101 has breaks down to EUR 0.20 "
             "at 500 units. Quantity breaks for W1, E1 and U201 were not listed beyond 1 unit.")
    L.append("")
    L.append("## Notes per item")
    L.append("")
    for it in bom["items"]:
        L.append(f"* **{it['ref']}**: {it['notes']}")
    L.append("")
    L.append("## Perspective: commercial keys (for comparison only)")
    L.append("")
    L.append("These are finished, certified or audited products with NFC and a sealed "
             "case. arduino-hsm is a development prototype and is not a cheaper "
             "alternative; its value is that every layer is open and modifiable.")
    L.append("")
    L.append("| Product | Price (EUR) | VAT | Source | Date |")
    L.append("|---|---:|---|---|---|")
    for c in bom["comparison"]:
        L.append(f"| {c['product']} | {c['price']:.2f} | {c['vat']} | {c['source']} | {c['date']} |")
    L.append("")
    L.append("## Not included")
    L.append("")
    L.append("* Shipping, customs, payment fees.")
    L.append("* Workshop consumables: hook-up wire, solder, heat-shrink (any stock).")
    L.append("* Tools: soldering iron, multimeter, 3D printer time and electricity.")
    L.append("* TO VERIFY TV-13: the Arduino Store price (EUR 120.80 incl. VAT) comes "
             "from a search snippet; DigiKey is used for the totals.")
    L.append("")
    return "\n".join(L)


def bom_html(bom: dict) -> str:
    t = totals(bom)
    rows = []
    for it in bom["items"]:
        qty = f"{it['qty']:g} {it.get('unit', '')}".strip()
        src = (f'<a href="{esc(it["price_source"])}">{esc(it["supplier"])}</a><br>{esc(it["price_date"])}'
               if it["price_source"] else "not priced")
        rows.append(
            f"<tr class='{esc(it['category'])}'><td><b>{esc(it['ref'])}</b></td><td class=n>{esc(qty)}</td>"
            f"<td>{esc(it['category'])}</td><td>{esc(it['description'])}</td>"
            f"<td>{esc(it['manufacturer'])}<br><code>{esc(it['mpn'])}</code></td>"
            f"<td>{esc(it['supplier_pn'])}</td>"
            f"<td class=n>{fmt(it.get('unit_price_excl_vat'))}</td>"
            f"<td class=n>{fmt(it.get('unit_price_incl_vat'))}</td>"
            f"<td class=n>{fmt(ext(it, 'unit_price_excl_vat'))}</td>"
            f"<td class=n>{fmt(ext(it, 'unit_price_incl_vat'))}</td><td class=src>{src}</td></tr>")
    trows = "".join(f"<tr><td>{esc(k)}</td><td class=n>{ex:.2f}</td><td class=n>{inc:.2f}</td></tr>"
                    for k, (ex, inc) in t.items())
    qrows = "".join(f"<tr><td class=n>{q}</td><td class=n>{unit_cost_at(bom, q):.2f}</td></tr>"
                    for q in (1, 10, 25))
    crows = "".join(f"<tr><td>{esc(c['product'])}</td><td class=n>{c['price']:.2f}</td>"
                    f"<td>{esc(c['vat'])}</td><td><a href='{esc(c['source'])}'>{esc(c['source'])}</a></td>"
                    f"<td>{esc(c['date'])}</td></tr>" for c in bom["comparison"])
    nrows = "".join(f"<li><b>{esc(i['ref'])}</b>: {esc(i['notes'])}</li>" for i in bom["items"])
    cats = "".join(f"<li><b>{esc(k)}</b>: {esc(v)}</li>" for k, v in bom["categories"].items())
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>arduino-hsm BOM</title>
<style>
@page {{ size: 297mm 210mm; margin: 12mm 12mm 12mm 12mm; }}
body {{ font-family: {FONT}; font-size: 8.2pt; color: #1a1a1a; }}
h1 {{ font-size: 15pt; margin: 0 0 2mm 0; }} h2 {{ font-size: 11pt; margin: 5mm 0 2mm 0; }}
table {{ border-collapse: collapse; width: 100%; page-break-inside: auto; }}
tr {{ page-break-inside: avoid; }}
th, td {{ border: 0.3pt solid #999; padding: 1.2mm 1.5mm; vertical-align: top; text-align: left; }}
th {{ background: #e8ecf3; }} td.n, th.n {{ text-align: right; white-space: nowrap; }}
tr.dnp td {{ color: #777; }} tr.variant-b td {{ background: #fff8ec; }}
code {{ font-family: {MONO}; font-size: 7.6pt; }}
.meta {{ color: #444; }} .warn {{ color: #b00020; }}
.row {{ display: flex; gap: 4%; align-items: flex-start; }} .half {{ width: 48%; }}
td.src {{ width: 22mm; }}
a {{ color: #1f4e9a; text-decoration: none; word-break: break-all; }}
</style></head><body>
<h1>arduino-hsm - bill of materials and cost estimate</h1>
<p class=meta>Revision {esc(bom['revision'])} &middot; prices consulted {esc(bom['date'])} &middot;
{esc(bom['currency'])} &middot; {esc(bom['vat_note'])} <b>{esc(bom['shipping_note'])}</b>
Generated from <code>hardware/bom.json</code> by <code>hardware/tools/make_hardware.py</code>.</p>
<h2>Bill of materials</h2>
<table><tr><th>Ref</th><th class=n>Qty</th><th>Category</th><th>Description</th><th>Manufacturer / MPN</th>
<th>Supplier P/N</th><th class=n>Unit excl.</th><th class=n>Unit incl.</th><th class=n>Ext. excl.</th>
<th class=n>Ext. incl.</th><th>Price source</th></tr>{''.join(rows)}</table>
<ul>{cats}</ul>
<h2>Cost estimate (per unit)</h2>
<div class=row><table class=half><tr><th>Scenario</th><th class=n>Excl. VAT</th><th class=n>Incl. VAT</th></tr>{trows}</table>
<table class=half><tr><th class=n>Order quantity</th><th class=n>Required items, per unit, excl. VAT</th></tr>{qrows}</table></div>
<h2>Perspective: commercial keys (comparison only, not equivalent products)</h2>
<table><tr><th>Product</th><th class=n>Price EUR</th><th>VAT</th><th>Source</th><th>Date</th></tr>{crows}</table>
<h2>Item notes</h2><ul>{nrows}</ul>
<p class=warn>TO VERIFY TV-13: Arduino Store price from a search snippet only. Board dimensions, pad
positions and module polarity items are listed in hardware/README.md.</p>
</body></html>"""


# ---------------------------------------------------------------------------
# PDF rendering (headless Chrome, as in yubikey-linux/docs/tools/md2pdf.py)
# ---------------------------------------------------------------------------
class BuildError(RuntimeError):
    pass


def find_chrome() -> Optional[str]:
    if os.environ.get("CHROME"):
        return os.environ["CHROME"]
    for c in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
        p = shutil.which(c)
        if p:
            return p
    return None


def html_to_pdf(html_in: Path, pdf_out: Path) -> None:
    chrome = find_chrome()
    if not chrome:
        raise BuildError("Chrome/Chromium not found (set CHROME=...)")
    tmp = pdf_out.with_suffix(".pdf.tmp")
    with tempfile.TemporaryDirectory() as profile:
        r = subprocess.run([chrome, "--headless=new", "--disable-gpu", "--no-sandbox",
                            f"--user-data-dir={profile}", "--no-pdf-header-footer",
                            "--virtual-time-budget=10000", f"--print-to-pdf={tmp}",
                            html_in.as_uri()], capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        raise BuildError("Chrome failed: " + r.stderr[-400:])
    if not tmp.exists() or tmp.read_bytes()[:5] != b"%PDF-":
        raise BuildError("Chrome produced no PDF")
    tmp.replace(pdf_out)


def render_enclosure(log=print) -> None:
    """Render the OpenSCAD case to STL and PNG when ``openscad`` is installed.

    The book embeds the PNG previews; the STL files are ready to slice.
    Skipped with a warning when OpenSCAD is not on the PATH, so the rest of
    the build does not depend on it.
    """
    exe = shutil.which("openscad")
    scad = HW_DIR / "enclosure" / "arduino-hsm-case.scad"
    if not exe or not scad.exists():
        log("  warn  openscad not found: enclosure renders not refreshed")
        return
    rdir = scad.parent / "render"
    rdir.mkdir(exist_ok=True)
    for part in ("base", "lid", "both"):
        define = f'part="{part}"'
        for args in (["-o", str(rdir / f"case-{part}.stl")],
                     ["-o", str(rdir / f"case-{part}.png"), "--imgsize=1600,1000", "--viewall",
                      "--autocenter", "--colorscheme=Tomorrow", "--projection=p"]):
            r = subprocess.run([exe, *args, "-D", define, str(scad)], capture_output=True, text=True, timeout=600)
            if r.returncode != 0:
                raise BuildError(f"openscad failed for {part}: {r.stderr[-300:]}")
    log(f"  SCAD  {rdir.relative_to(HW_DIR.parent)}: base, lid, both (.stl, .png)")


def schematic_html(svgs: Sequence[str]) -> str:
    pages = "\n".join(f'<div class="page">{s}</div>' for s in svgs)
    return ("<!DOCTYPE html><html><head><meta charset='utf-8'><title>arduino-hsm schematic</title>"
            "<style>@page { size: 297mm 210mm; margin: 0; } html,body { margin:0; padding:0; }"
            ".page { width:297mm; height:210mm; overflow:hidden; page-break-after: always; }"
            ".page:last-child { page-break-after: auto; } svg { display:block; }</style></head>"
            f"<body>{pages}</body></html>")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def generate(out: Path, pdf: bool = True, log=print) -> Dict[str, Path]:
    """Write every output into ``out``. Returns the produced paths by key."""
    out.mkdir(parents=True, exist_ok=True)
    sch_dir = out / "schematic"
    sch_dir.mkdir(exist_ok=True)
    produced: Dict[str, Path] = {}

    sheets = build_sheets()
    svgs = [s.svg() for s in sheets]
    for name, svg in zip(SHEET_FILES, svgs):
        p = sch_dir / name
        p.write_text(svg, encoding="utf-8")
        produced[name] = p
    log(f"  SVG   {len(svgs)} schematic sheets -> {sch_dir}")

    bom = load_bom()
    (out / "bom.csv").write_text(bom_csv(bom), encoding="utf-8")
    produced["bom.csv"] = out / "bom.csv"
    (out / "cost-estimate.md").write_text(cost_markdown(bom), encoding="utf-8")
    produced["cost-estimate.md"] = out / "cost-estimate.md"
    log("  BOM   bom.csv, cost-estimate.md")

    if pdf:
        with tempfile.TemporaryDirectory() as td:
            render_enclosure(log)
            sys.dont_write_bytecode = True  # never leave __pycache__ in the repo
            if str(Path(__file__).resolve().parent) not in sys.path:
                sys.path.insert(0, str(Path(__file__).resolve().parent))
            import make_book  # same directory; imported lazily (pandoc/pypdf only needed here)
            try:
                make_book.build(out / "arduino-hsm-schematic.pdf", log=log, svg_dir=sch_dir)
            except make_book.BookError as e:
                raise BuildError(str(e))
            h2 = Path(td) / "bom.html"
            h2.write_text(bom_html(bom), encoding="utf-8")
            html_to_pdf(h2, out / "arduino-hsm-bom.pdf")
        produced["schematic.pdf"] = out / "arduino-hsm-schematic.pdf"
        produced["bom.pdf"] = out / "arduino-hsm-bom.pdf"
        log("  PDF   arduino-hsm-schematic.pdf (book), arduino-hsm-bom.pdf")
    return produced


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", type=Path, default=HW_DIR, help="output directory (default: hardware/)")
    ap.add_argument("--no-pdf", action="store_true", help="skip the Chrome PDF rendering")
    a = ap.parse_args(argv)
    try:
        generate(a.out, pdf=not a.no_pdf)
    except (BuildError, SchematicError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
