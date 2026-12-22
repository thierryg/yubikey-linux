#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Assemble hardware/arduino-hsm-schematic.pdf, the complete project book.

The book contains, in this order:

1. a cover and a table of contents with page numbers;
2. the explanation of the schematic (docs/hardware/schematic-explained.md);
3. the schematic sheets (A4 landscape, the SVGs from hardware/schematic/);
4. the enclosure renders made with OpenSCAD (hardware/enclosure/render/);
5. the hardware guide, the bill of materials and the cost estimate;
6. the price comparison with YubiKey and Nitrokey (docs/price-comparison.md);
7. the explanation of the firmware (docs/firmware-explained.md);
8. every other Markdown file of the repository, as appendices.

Markdown is converted with pandoc (GitHub-flavored Markdown), the HTML is
printed by headless Chrome (named pages for the landscape sheets, CSS page
margin boxes for the running header and page numbers). The table of contents
needs two passes: the first PDF is searched with pypdf for invisible chapter
markers to learn the page of each chapter, then the book is printed again
with the numbers filled in. Without pypdf the TOC has no page numbers.

Usage: python3 -B hardware/tools/make_book.py [--out FILE] [--keep-html]
"""
from __future__ import annotations

import argparse
import datetime as _dt
import html
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence

ROOT = Path(__file__).resolve().parents[2]
HW_DIR = ROOT / "hardware"
OUT_PDF = HW_DIR / "arduino-hsm-schematic.pdf"
RENDER_DIR = HW_DIR / "enclosure" / "render"
SCAD_FILE = HW_DIR / "enclosure" / "arduino-hsm-case.scad"
TITLE = "arduino-hsm"
SUBTITLE = "Schematic, hardware, firmware and cost book"
REVISION = "0.1"

# Directories never scanned for appendices.
EXCLUDED_DIRS = {".git", "build", "node_modules", "__pycache__", ".venv"}


class BookError(RuntimeError):
    """Raised when the book cannot be produced."""


@dataclass
class Part:
    """One chapter of the book."""

    key: str
    title: str
    body: str  # HTML
    landscape: bool = False
    appendix: bool = False
    source: Optional[Path] = None
    page: Optional[int] = None
    children: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------
def pandoc_html(md_path: Path) -> str:
    """Convert one Markdown file to an HTML fragment, fixing relative images."""
    if not shutil.which("pandoc"):
        raise BookError("pandoc not found")
    text = render_dot_blocks(md_path.read_text(encoding="utf-8"))
    r = subprocess.run(["pandoc", "-f", "gfm", "-t", "html5", "--no-highlight"], input=text,
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise BookError(f"pandoc failed on {md_path}: {r.stderr[-300:]}")
    base = md_path.parent

    def fix(m: "re.Match[str]") -> str:
        src = m.group(2)
        if re.match(r"^[a-z]+:", src) or src.startswith("/"):
            return m.group(0)
        return f'{m.group(1)}{(base / src).resolve().as_uri()}{m.group(3)}'

    return re.sub(r'(<img[^>]*\ssrc=")([^"]+)(")', fix, r.stdout)


DOT_BLOCK = re.compile(r"^```dot[ \t]*\n(.*?)^```[ \t]*$", re.S | re.M)


def render_dot_blocks(text: str) -> str:
    """Replace ```dot fenced blocks with inline SVG rendered by Graphviz.

    The Markdown stays readable as source (the DOT text) while the book shows
    the diagram. Without Graphviz the block is left as code.
    """
    dot = shutil.which("dot")
    if not dot:
        return text

    def repl(m: "re.Match[str]") -> str:
        r = subprocess.run([dot, "-Tsvg"], input=m.group(1), capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise BookError("dot failed: " + r.stderr[-300:])
        svg = re.sub(r"<\?xml[^>]*\?>|<!DOCTYPE[^>]*>", "", r.stdout)
        svg = re.sub(r"<!--.*?-->", "", svg, flags=re.S)
        # Scale to the text width, keep the aspect ratio.
        svg = re.sub(r'<svg width="[^"]*" height="[^"]*"', '<svg class="diagram"', svg, count=1)
        return '\n<div class="diagram">' + svg.strip() + "</div>\n"

    return DOT_BLOCK.sub(repl, text)


def first_heading(md_path: Path) -> str:
    for line in md_path.read_text(encoding="utf-8").splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return md_path.stem


def strip_first_h1(fragment: str) -> str:
    """Remove the first <h1> (the chapter title is printed by the book)."""
    return re.sub(r"<h1[^>]*>.*?</h1>", "", fragment, count=1, flags=re.S)


def md_part(key: str, path: Path, title: Optional[str] = None, appendix: bool = False) -> Optional[Part]:
    if not path.exists():
        print(f"  warn  {path.relative_to(ROOT)} missing, chapter skipped", file=sys.stderr)
        return None
    body = strip_first_h1(pandoc_html(path))
    t = title or first_heading(path)
    rel = path.relative_to(ROOT).as_posix()
    body = f'<p class="source">Source: <code>{html.escape(rel)}</code></p>' + body
    return Part(key, t, body, appendix=appendix, source=path)


def all_markdown() -> List[Path]:
    files = []
    for p in sorted(ROOT.rglob("*.md")):
        rel = p.relative_to(ROOT)
        if any(part in EXCLUDED_DIRS or part.startswith("build") for part in rel.parts[:-1]):
            continue
        files.append(p)
    return files


# ---------------------------------------------------------------------------
# Special chapters
# ---------------------------------------------------------------------------
def sheets_part(svg_dir: Optional[Path] = None) -> Optional[Part]:
    svgs = sorted((svg_dir or HW_DIR / "schematic").glob("sheet-*.svg"))
    if not svgs:
        print("  warn  no schematic SVG (run make_hardware.py first)", file=sys.stderr)
        return None
    pages = []
    for s in svgs:
        svg = s.read_text(encoding="utf-8")
        svg = re.sub(r"<\?xml[^>]*\?>", "", svg)
        pages.append(f'<div class="sheet">{svg}</div>')
    return Part("sheets", "Schematic sheets", "\n".join(pages), landscape=True)


def scad_parameters() -> List[str]:
    """Top-level 'name = value; // comment' lines of the OpenSCAD file."""
    if not SCAD_FILE.exists():
        return []
    out = []
    for line in SCAD_FILE.read_text(encoding="utf-8").splitlines():
        if re.match(r"^[a-z_][a-z0-9_]*\s*=", line):
            out.append(line.rstrip())
    return out


def openscad_version() -> str:
    exe = shutil.which("openscad")
    if not exe:
        return "OpenSCAD (not found on PATH at build time)"
    r = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=60)
    return (r.stdout + r.stderr).strip().splitlines()[-1] if (r.stdout or r.stderr) else "OpenSCAD"


def enclosure_part() -> Optional[Part]:
    imgs = [(RENDER_DIR / f"case-{p}.png", c) for p, c in
            (("both", "Base and lid side by side"), ("base", "Base: USB-C opening, button bay, wire channel"),
             ("lid", "Lid: light-pipe hole over the RGB LED, optional reset pin hole"))]
    figs = []
    for path, caption in imgs:
        if path.exists():
            figs.append(f'<figure><img src="{path.resolve().as_uri()}" alt="{html.escape(caption)}">'
                        f"<figcaption>{html.escape(caption)}</figcaption></figure>")
    if not figs:
        return None
    params = scad_parameters()
    ptable = ""
    if params:
        ptable = ("<h2>Parameters of the model</h2><p>Top-level parameters of "
                  "<code>hardware/enclosure/arduino-hsm-case.scad</code>. Board dimensions are "
                  "<strong>TO VERIFY (TV-07)</strong>: measure the board before printing.</p>"
                  f"<pre>{html.escape(chr(10).join(params))}</pre>")
    note = ("<div class='note'><strong>Tool used: OpenSCAD.</strong> The enclosure is modeled in "
            "OpenSCAD (https://openscad.org, free software, GPL-2.0). These images and the STL files in "
            "<code>hardware/enclosure/render/</code> were rendered with "
            f"<strong>{html.escape(openscad_version())}</strong> (official AppImage, SHA-256 "
            "<code>f758528f2cd213f773c7a105fb63bf3b45bf754b0f586fbb7c9cd653ffcd0882</code>) using "
            "<code>openscad -o case-&lt;part&gt;.stl -D 'part=\"&lt;part&gt;\"' arduino-hsm-case.scad</code>."
            "</div>")
    body = note + "".join(figs) + ptable
    return Part("enclosure", "Enclosure (OpenSCAD renders)", body)


# ---------------------------------------------------------------------------
# HTML assembly
# ---------------------------------------------------------------------------
CSS = """
@page {
  size: A4; margin: 20mm 16mm 18mm 16mm;
  @top-left { content: "arduino-hsm"; font: 600 8pt 'DejaVu Sans', sans-serif; color: #1f4e79; }
  @top-right { content: "Schematic, hardware, firmware and cost book, rev REV"; font: 8pt 'DejaVu Sans', sans-serif; color: #777; }
  @bottom-right { content: "Page " counter(page) " / " counter(pages); font: 8pt 'DejaVu Sans', sans-serif; color: #555; }
  @bottom-left { content: "MIT License, DATE"; font: 8pt 'DejaVu Sans', sans-serif; color: #999; }
}
@page cover { margin: 0; @top-left { content: none; } @top-right { content: none; }
  @bottom-right { content: none; } @bottom-left { content: none; } }
@page sheet { size: 297mm 210mm; margin: 0; @top-left { content: none; } @top-right { content: none; }
  @bottom-right { content: none; } @bottom-left { content: none; } }
html { font: 10pt/1.42 'DejaVu Sans', 'Liberation Sans', sans-serif; color: #1a1a1a; }
body { margin: 0; }
.cover { page: cover; height: 297mm; box-sizing: border-box; padding: 60mm 22mm 0 22mm;
  background: linear-gradient(160deg, #0f2a44 0%, #1f4e79 60%, #2e75b6 100%); color: #fff; }
.cover h1 { font-size: 34pt; margin: 0 0 6mm 0; border: 0; color: #fff; }
.cover .sub { font-size: 15pt; margin-bottom: 18mm; color: #dbe8f5; }
.cover table { color: #fff; border: 0; font-size: 10.5pt; }
.cover td { border: 0; padding: 1.2mm 6mm 1.2mm 0; background: none; }
.toc { break-before: page; }
.toc h1 { margin-top: 0; }
.toc ol { list-style: none; padding: 0; margin: 0; }
.toc li { display: flex; border-bottom: 1px dotted #bbb; padding: 1.3mm 0; }
.toc li .t { flex: 1; } .toc li .n { width: 14mm; text-align: right; color: #1f4e79; font-weight: 600; }
.toc li.app { font-size: 9pt; color: #333; }
.toc h2 { font-size: 11pt; margin: 6mm 0 2mm 0; }
.chapter { break-before: page; }
.chapter > h1 { font-size: 19pt; color: #1f4e79; border-bottom: 2px solid #1f4e79; padding-bottom: 2mm; margin: 0 0 4mm 0; }
.chapter.appendix > h1 { font-size: 15pt; }
h2 { font-size: 13.5pt; color: #1f4e79; margin: 6mm 0 2mm 0; break-after: avoid; }
h3 { font-size: 11.5pt; color: #2e75b6; margin: 4mm 0 1.5mm 0; break-after: avoid; }
h4 { font-size: 10.5pt; margin: 3mm 0 1mm 0; break-after: avoid; }
p.source { font-size: 8pt; color: #777; margin: -2mm 0 4mm 0; }
table { border-collapse: collapse; width: 100%; margin: 2.5mm 0 4mm 0; font-size: 8.4pt; }
th, td { border: 1px solid #c9d3de; padding: 1.2mm 1.6mm; vertical-align: top; text-align: left;
  overflow-wrap: anywhere; }
th { background: #e8eff7; }
tr { break-inside: avoid; }
code { font: 8.6pt 'DejaVu Sans Mono', monospace; background: #f3f5f7; padding: 0 0.6mm; overflow-wrap: anywhere; }
pre { font: 8pt/1.35 'DejaVu Sans Mono', monospace; background: #f6f8fa; border: 1px solid #dde3ea;
  padding: 2.5mm; white-space: pre-wrap; overflow-wrap: anywhere; break-inside: avoid; }
pre code { background: none; padding: 0; }
blockquote, .note { border-left: 3px solid #2e75b6; background: #eef4fb; margin: 3mm 0; padding: 2mm 3mm; }
blockquote p { margin: 1mm 0; }
figure { margin: 4mm 0; text-align: center; break-inside: avoid; }
figure img { max-width: 100%; max-height: 95mm; border: 1px solid #ddd; }
figcaption { font-size: 8.5pt; color: #555; margin-top: 1mm; }
img { max-width: 100%; }
a { color: #1f4e79; text-decoration: none; }
.sheet { page: sheet; width: 297mm; height: 210mm; overflow: hidden; break-before: page; }
.sheet svg { display: block; width: 297mm; height: 210mm; }
div.diagram { margin: 4mm 0; text-align: center; break-inside: avoid; }
svg.diagram { max-width: 100%; height: auto; max-height: 200mm; }
.mk { font-size: 1px; color: #fff; line-height: 0; }
"""


def marker(key: str) -> str:
    return f"QQMK{key.upper().replace('-', '')}QQ"


def toc_html(parts: Sequence[Part]) -> str:
    def li(p: Part) -> str:
        n = str(p.page) if p.page else ""
        cls = ' class="app"' if p.appendix else ""
        return f'<li{cls}><span class="t">{html.escape(p.title)}</span><span class="n">{n}</span></li>'

    main = "".join(li(p) for p in parts if not p.appendix)
    apps = "".join(li(p) for p in parts if p.appendix)
    return (f'<section class="toc"><h1>Contents</h1><ol>{main}</ol>'
            f'<h2>Appendices: every Markdown file of the repository</h2><ol>{apps}</ol></section>')


def cover_html(parts: Sequence[Part]) -> str:
    today = _dt.date.today().isoformat()
    rows = [("Project", "arduino-hsm, open-source YubiKey-style USB HSM"),
            ("Hardware", "Arduino Portenta H7 (ABX00042) + on-board NXP SE050C2"),
            ("Revision", REVISION), ("Date", today), ("License", "MIT"),
            ("Chapters", f"{sum(1 for p in parts if not p.appendix)} + "
                         f"{sum(1 for p in parts if p.appendix)} appendices")]
    trs = "".join(f"<tr><td>{html.escape(a)}</td><td><strong>{html.escape(b)}</strong></td></tr>" for a, b in rows)
    return (f'<section class="cover"><h1>{TITLE}</h1><div class="sub">{SUBTITLE}</div>'
            f"<table>{trs}</table></section>")


def book_html(parts: Sequence[Part]) -> str:
    css = CSS.replace("REV", REVISION).replace("DATE", _dt.date.today().isoformat())
    chunks = [cover_html(parts), toc_html(parts)]
    for p in parts:
        mk = f'<span class="mk">{marker(p.key)}</span>'
        if p.landscape:
            # The marker goes on the first landscape page (inside the sheet).
            body = p.body.replace('<div class="sheet">', f'<div class="sheet">{mk}', 1)
            chunks.append(body)
        else:
            cls = "chapter appendix" if p.appendix else "chapter"
            chunks.append(f'<section class="{cls}"><h1>{mk}{html.escape(p.title)}</h1>{p.body}</section>')
    return (f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>{TITLE} book</title>"
            f"<style>{css}</style></head><body>{''.join(chunks)}</body></html>")


# ---------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------
def find_chrome() -> str:
    for c in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
        p = shutil.which(c)
        if p:
            return p
    raise BookError("Chrome/Chromium not found")


def print_pdf(html_file: Path, pdf: Path) -> None:
    chrome = find_chrome()
    with tempfile.TemporaryDirectory() as profile:
        r = subprocess.run([chrome, "--headless=new", "--disable-gpu", "--no-sandbox",
                            f"--user-data-dir={profile}", "--no-pdf-header-footer",
                            "--allow-file-access-from-files", "--virtual-time-budget=20000",
                            f"--print-to-pdf={pdf}", html_file.as_uri()],
                           capture_output=True, text=True, timeout=600)
    if r.returncode != 0 or not pdf.exists() or pdf.read_bytes()[:5] != b"%PDF-":
        raise BookError("Chrome failed: " + r.stderr[-400:])


def chapter_pages(pdf: Path, parts: Sequence[Part]) -> Dict[str, int]:
    try:
        from pypdf import PdfReader  # type: ignore
    except ImportError:
        print("  warn  pypdf not available: TOC without page numbers", file=sys.stderr)
        return {}
    reader = PdfReader(str(pdf))
    wanted = {marker(p.key): p.key for p in parts}
    found: Dict[str, int] = {}
    for i, page in enumerate(reader.pages, start=1):
        text = (page.extract_text() or "").replace(" ", "").replace("\n", "")
        for mk, key in wanted.items():
            if key not in found and mk in text:
                found[key] = i
    return found


def page_count(pdf: Path) -> int:
    try:
        from pypdf import PdfReader  # type: ignore
        return len(PdfReader(str(pdf)).pages)
    except ImportError:
        return 0


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def collect_parts(svg_dir: Optional[Path] = None) -> List[Part]:
    plan = [
        ("schematic-explained", lambda: md_part("schematic-explained", ROOT / "docs/hardware/schematic-explained.md",
                                                "How the schematic works")),
        ("sheets", lambda: sheets_part(svg_dir)),
        ("enclosure", enclosure_part),
        ("hardware-guide", lambda: md_part("hardware-guide", HW_DIR / "README.md", "Hardware guide: wiring, assembly, bring-up")),
        ("cost", lambda: md_part("cost", HW_DIR / "cost-estimate.md", "Bill of materials and cost estimate")),
        ("prices", lambda: md_part("prices", ROOT / "docs/price-comparison.md",
                                   "Price comparison: arduino-hsm, YubiKey, Nitrokey")),
        ("firmware", lambda: md_part("firmware", ROOT / "docs/firmware-explained.md", "How the firmware works")),
        ("security", lambda: md_part("security", ROOT / "docs/security-model.md", "Security model")),
        ("simulator", lambda: md_part("simulator", ROOT / "docs/simulator.md", "Linux simulator")),
        ("user-guide", lambda: md_part("user-guide", ROOT / "docs/user-guide.md", "User guide (Linux)")),
    ]
    parts: List[Part] = []
    for _key, make in plan:
        p = make()
        if p is not None:
            parts.append(p)
    used = {p.source.resolve() for p in parts if p.source is not None}
    for i, md in enumerate(all_markdown(), start=1):
        if md.resolve() in used:
            continue
        rel = md.relative_to(ROOT).as_posix()
        p = md_part(f"app{i:03d}", md, f"{rel}: {first_heading(md)}", appendix=True)
        if p is not None:
            parts.append(p)
    return parts


README_IMAGES = ROOT / "docs" / "images"


def export_readme_images(pdf: Path, log=print) -> None:
    """Render the schematic sheets of the book to PNG for README.md.

    Uses pdftoppm (poppler-utils); skipped with a warning when absent.
    """
    exe = shutil.which("pdftoppm")
    if not exe:
        log("  warn  pdftoppm not found: README images not refreshed")
        return
    try:
        from pypdf import PdfReader  # type: ignore
    except ImportError:
        return
    reader = PdfReader(str(pdf))
    sheets = [i + 1 for i, p in enumerate(reader.pages) if float(p.mediabox.width) > float(p.mediabox.height)]
    README_IMAGES.mkdir(parents=True, exist_ok=True)
    for n, page in enumerate(sheets, start=1):
        target = README_IMAGES / f"schematic-sheet-{n}"
        subprocess.run([exe, "-png", "-r", "110", "-singlefile", "-f", str(page), "-l", str(page), str(pdf),
                        str(target)], check=True, capture_output=True, timeout=120)
    cover = README_IMAGES / "book-cover"
    subprocess.run([exe, "-png", "-r", "60", "-singlefile", "-f", "1", "-l", "2", str(pdf), str(cover)],
                   check=True, capture_output=True, timeout=120)
    render = ROOT / "hardware" / "enclosure" / "render" / "case-both.png"
    if render.exists():
        shutil.copyfile(render, README_IMAGES / "enclosure.png")
    log(f"  PNG   docs/images: {len(sheets)} schematic sheets, book cover, enclosure")


def build(out: Path = OUT_PDF, keep_html: bool = False, log=print, svg_dir: Optional[Path] = None) -> Path:
    """Print the book to @out; ``svg_dir`` overrides hardware/schematic/."""
    parts = collect_parts(svg_dir)
    with tempfile.TemporaryDirectory() as td:
        h = Path(td) / "book.html"
        tmp_pdf = Path(td) / "book.pdf"
        h.write_text(book_html(parts), encoding="utf-8")
        print_pdf(h, tmp_pdf)
        pages = chapter_pages(tmp_pdf, parts)
        if pages:
            for p in parts:
                p.page = pages.get(p.key)
            h.write_text(book_html(parts), encoding="utf-8")
            print_pdf(h, tmp_pdf)
            check = chapter_pages(tmp_pdf, parts)
            moved = [p.key for p in parts if check.get(p.key) != p.page]
            if moved:
                raise BookError(f"TOC page numbers moved between passes: {moved}")
        if keep_html:
            shutil.copy(h, out.with_suffix(".html"))
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(tmp_pdf, out)
    if out.resolve() == OUT_PDF.resolve():
        export_readme_images(out, log)
    n = page_count(out)
    log(f"  BOOK  {out.relative_to(ROOT) if out.is_relative_to(ROOT) else out}: "
        f"{len(parts)} chapters, {n} pages")
    return out


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", type=Path, default=OUT_PDF)
    ap.add_argument("--keep-html", action="store_true", help="also write the intermediate HTML")
    a = ap.parse_args(argv)
    try:
        build(a.out, a.keep_html)
    except BookError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
