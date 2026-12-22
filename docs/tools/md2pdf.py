#!/usr/bin/env python3
"""md2pdf.py -- build a self-contained PDF book from a directory of Markdown chapters.

Usage::

    md2pdf.py DOC_DIR [-o OUTPUT.pdf] [--html-only] [--engine chrome|weasyprint] [--keep-build]

``DOC_DIR`` (e.g. ``docs/bible`` or ``docs/architecture``) holds:

* ``00-front.md`` -- YAML metadata block (``title``, ``subtitle``, ``date``,
  ``lang``, plus the build keys ``pdf: NAME.pdf`` and ``footer: TEXT``)
  followed by the front matter (preface, how to read);
* ``chapters.txt`` -- chapter files in order, one per line; a trailing
  ``noindex`` flag excludes a chapter from the generated index (``#``
  comments allowed). Without it, every ``NN-*.md`` is used in name order;
* ``diagrams/*.dot`` (Graphviz) and ``diagrams/*.seq`` (``mkseq.py``),
  rendered to ``build/diagrams/*.svg`` and referenced as ``diagrams/NAME.svg``;
* ``index-terms.txt`` (optional) -- one term per line, ``|``-separated
  aliases; an index linking each term to the sections mentioning it is
  appended to the book.

Pipeline: diagrams -> chapter concatenation (``<!-- include-code: LANG PATH -->``
expansion, chapter numbering from the ``NN`` file prefix, stable heading ids)
-> index -> pandoc (self-contained HTML, TOC) -> headless Chrome/Chromium or
WeasyPrint -> PDF. Only the Python standard library is used; external tools:
pandoc, graphviz ``dot`` and a PDF engine.

Exit status: 0 success, 1 build error, 2 usage error.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import html
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import OrderedDict
from pathlib import Path
from typing import Dict, List, Optional, Tuple

TOOLS = Path(__file__).resolve().parent
FENCE = re.compile(r"^(```+|~~~+)")
HEADING = re.compile(r"^(#{1,3})\s+(.*?)\s*$")
INCLUDE = re.compile(r"^<!--\s*include-code:\s*(\S+)\s+(\S+)\s*-->\s*$")


class BuildError(Exception):
    """Fatal build problem (message shown to the user)."""


def log(msg: str) -> None:
    print(msg, file=sys.stderr)


# ----------------------------------------------------------------- metadata
def read_front(doc_dir: Path) -> Tuple[Dict[str, str], str]:
    """Parse ``00-front.md``: (metadata dict, full text)."""
    front = doc_dir / "00-front.md"
    if not front.exists():
        raise BuildError(f"{front} not found")
    text = front.read_text(encoding="utf-8")
    m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    if not m:
        raise BuildError(f"{front}: missing YAML metadata block")
    meta: Dict[str, str] = {}
    for line in m.group(1).splitlines():
        km = re.match(r"^(\w[\w-]*):\s*(.*)$", line)
        if km:
            meta[km.group(1)] = km.group(2).strip().strip('"')
    # build-only keys are not pandoc metadata
    body = re.sub(r"^(pdf|footer):.*\n", "", m.group(0), flags=re.M) + text[m.end():]
    return meta, body


def chapter_list(doc_dir: Path) -> List[Tuple[Path, bool]]:
    """``[(path, indexed)]`` in book order."""
    lst = doc_dir / "chapters.txt"
    out: List[Tuple[Path, bool]] = []
    if lst.exists():
        for raw in lst.read_text(encoding="utf-8").splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            p = doc_dir / parts[0]
            if not p.exists():
                raise BuildError(f"chapters.txt: {parts[0]} not found")
            out.append((p, "noindex" not in parts[1:]))
    else:
        out = [(p, True) for p in sorted(doc_dir.glob("[0-9][0-9]-*.md")) if not p.name.startswith("00-")]
    if not out:
        raise BuildError(f"no chapters in {doc_dir}")
    return out


# ----------------------------------------------------------------- diagrams
def render_diagrams(doc_dir: Path, build: Path) -> int:
    """Render ``.dot``/``.seq`` sources to SVG (only when out of date)."""
    src = doc_dir / "diagrams"
    dst = build / "diagrams"
    dst.mkdir(parents=True, exist_ok=True)
    n = 0
    for f in sorted(src.glob("*")) if src.is_dir() else []:
        if f.suffix == ".svg":
            shutil.copy2(f, dst / f.name)
            continue
        if f.suffix not in (".dot", ".seq"):
            continue
        svg = dst / (f.stem + ".svg")
        if svg.exists() and svg.stat().st_mtime >= f.stat().st_mtime:
            continue
        if f.suffix == ".dot":
            r = subprocess.run(["dot", "-Tsvg", str(f), "-o", str(svg)], capture_output=True, text=True)
        else:
            r = subprocess.run([sys.executable, "-B", str(TOOLS / "mkseq.py"), str(f)], capture_output=True, text=True)
            if r.returncode == 0:
                svg.write_text(r.stdout, encoding="utf-8")
        if r.returncode != 0:
            raise BuildError(f"diagram {f.name}: {r.stderr.strip()}")
        n += 1
    return n


# ------------------------------------------------------------------ assembly
class Section:
    """One heading (level 1-3) and the prose below it."""

    def __init__(self, sid: str, level: int, title: str, chapter: str, indexed: bool) -> None:
        self.id, self.level, self.title, self.chapter, self.indexed = sid, level, title, chapter, indexed
        self.text: List[str] = []


def _plain(title: str) -> str:
    """Heading text without attributes and Markdown emphasis."""
    title = re.sub(r"\s*\{[^}]*\}\s*$", "", title)
    return re.sub(r"[*_`]", "", title).strip()


def _with_id(title: str, sid: str) -> str:
    m = re.search(r"\{([^}]*)\}\s*$", title)
    if m:
        if "#" in m.group(1):
            return title
        return title[:m.start()] + "{#" + sid + " " + m.group(1) + "}"
    return f"{title} {{#{sid}}}"


def assemble(doc_dir: Path, chapters: List[Tuple[Path, bool]]) -> Tuple[str, List[Section]]:
    """Concatenate chapters with numbering, ids and include-code expansion."""
    out: List[str] = []
    sections: List[Section] = []
    counter = 0
    for path, indexed in chapters:
        num_m = re.match(r"^(\d+)-", path.name)
        num = int(num_m.group(1)) if num_m else None
        fence: Optional[str] = None
        chapter_title = path.stem
        cur: Optional[Section] = None
        for line in path.read_text(encoding="utf-8").splitlines():
            if fence:
                out.append(line)
                if line.startswith(fence):
                    fence = None
                continue
            fm = FENCE.match(line)
            if fm:
                fence = fm.group(1)
                out.append(line)
                continue
            im = INCLUDE.match(line)
            if im:
                lang, rel = im.groups()
                inc = (path.parent / rel).resolve()
                if not inc.is_file():
                    raise BuildError(f"{path.name}: cannot include {rel}")
                out.append(f"````{{.{lang} .listing}}")
                out.extend(inc.read_text(encoding="utf-8").rstrip("\n").splitlines())
                out.append("````")
                continue
            hm = HEADING.match(line)
            if hm:
                level, title = len(hm.group(1)), hm.group(2)
                counter += 1
                sid = re.search(r"\{#([^\s}]+)", title)
                sid = sid.group(1) if sid else f"s{counter}"
                if level == 1:
                    chapter_title = _plain(title)
                    if num is not None and 0 < num < 90 and not re.match(r"^\d+\.", title):
                        title = f"{num}. {title}"
                line = f"{hm.group(1)} {_with_id(title, sid)}"
                cur = Section(sid, level, _plain(hm.group(2)), chapter_title, indexed)
                sections.append(cur)
            elif cur is not None:
                cur.text.append(line)
            out.append(line)
        if fence:
            raise BuildError(f"{path.name}: unterminated code fence")
        out.append("")
    return "\n".join(out) + "\n", sections


# --------------------------------------------------------------------- index
def _term_regex(alias: str) -> re.Pattern:
    """Word-bounded matcher; short upper-case acronyms are case-sensitive."""
    flags = 0 if (alias.upper() == alias and len(alias) <= 8) or any(c.isupper() for c in alias[1:]) else re.I
    return re.compile(r"(?<![\w-])" + re.escape(alias) + r"(?![\w-])", flags)


def load_terms(doc_dir: Path) -> List[List[str]]:
    """Index terms (lists of aliases), deduplicated by display name."""
    f = doc_dir / "index-terms.txt"
    if not f.exists():
        return []
    seen: "OrderedDict[str, List[str]]" = OrderedDict()
    for raw in f.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        aliases = [a.strip() for a in line.split("|") if a.strip()]
        key = aliases[0].lower()
        if key in seen:
            seen[key] += [a for a in aliases if a not in seen[key]]
        else:
            seen[key] = aliases
    return list(seen.values())


def build_index(terms: List[List[str]], sections: List[Section], max_refs: int = 10) -> Tuple[str, int]:
    """Markdown (raw HTML) of the index; returns (markdown, number of entries)."""
    entries: Dict[str, List[Section]] = {}
    targets = [s for s in sections if s.indexed and s.level >= 2]
    for aliases in terms:
        rxs = [_term_regex(a) for a in aliases]
        hits = []
        for s in targets:
            blob = s.title + "\n" + "\n".join(s.text)
            if any(rx.search(blob) for rx in rxs):
                hits.append(s)
        if hits:
            # Prefer sections whose title names the term, then document order.
            hits.sort(key=lambda s: (not any(rx.search(s.title) for rx in rxs), sections.index(s)))
            entries[aliases[0]] = sorted(hits[:max_refs], key=sections.index)
    if not entries:
        return "", 0
    parts = ['# Index {#index .unnumbered}', ""]
    letters: "OrderedDict[str, List[str]]" = OrderedDict()
    for term in sorted(entries, key=lambda t: re.sub(r"[^0-9a-z]", "", t.lower()) or t.lower()):
        first = re.sub(r"[^0-9A-Za-z]", "", term)[:1].upper()
        letter = first if first.isalpha() else "#"
        links = ", ".join(f'<a href="#{s.id}" title="{html.escape(s.chapter)}">{html.escape(s.title)}</a>'
                          for s in entries[term])
        letters.setdefault(letter, []).append(f"<p><b>{html.escape(term)}</b> — {links}</p>")
    for letter, items in letters.items():
        parts.append(f'<div class="index-letter">{letter}</div>')
        parts.append('<div class="index-entries">' + "".join(items) + "</div>")
        parts.append("")
    return "\n".join(parts) + "\n", len(entries)


# ---------------------------------------------------------------- rendering
def pandoc_html(md: Path, html_out: Path, css: Path, resource_dirs: List[Path]) -> None:
    help_text = subprocess.run(["pandoc", "--help"], capture_output=True, text=True).stdout
    embed = "--embed-resources" if "--embed-resources" in help_text else "--self-contained"
    hl = "--syntax-highlighting=pygments" if "--syntax-highlighting" in help_text else "--highlight-style=pygments"
    cmd = ["pandoc", str(md), "--from", "markdown+pipe_tables+task_lists+implicit_figures-tex_math_dollars",
           "--to", "html5", "--standalone", embed, "--resource-path=" + ":".join(map(str, resource_dirs)),
           "--css", str(css), "--toc", "--toc-depth=2", hl, "-o", str(html_out)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    warnings = [w for w in r.stderr.splitlines() if w.strip()]
    for w in warnings[:20]:
        log("  pandoc: " + w)
    if r.returncode != 0:
        raise BuildError("pandoc failed")


def find_chrome() -> Optional[str]:
    if os.environ.get("CHROME"):
        return os.environ["CHROME"]
    for c in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
        p = shutil.which(c)
        if p:
            return p
    return None


def to_pdf(html_in: Path, pdf_out: Path, engine: Optional[str]) -> str:
    chrome = find_chrome()
    engine = engine or ("chrome" if chrome else "weasyprint" if shutil.which("weasyprint") else "")
    if not engine:
        raise BuildError("no PDF engine: install google-chrome/chromium or weasyprint")
    tmp = pdf_out.with_suffix(".pdf.tmp")
    if engine == "chrome":
        if not chrome:
            raise BuildError("Chrome/Chromium not found (set CHROME=...)")
        with tempfile.TemporaryDirectory() as profile:
            r = subprocess.run([chrome, "--headless=new", "--disable-gpu", "--no-sandbox",
                                f"--user-data-dir={profile}", "--no-pdf-header-footer",
                                "--virtual-time-budget=20000", f"--print-to-pdf={tmp}", html_in.as_uri()],
                               capture_output=True, text=True, timeout=900)
        if r.returncode != 0:
            raise BuildError("Chrome failed: " + r.stderr[-400:])
    elif engine == "weasyprint":
        r = subprocess.run(["weasyprint", str(html_in), str(tmp)], capture_output=True, text=True)
        if r.returncode != 0:
            raise BuildError("weasyprint failed: " + r.stderr[-400:])
    else:
        raise BuildError(f"unknown engine {engine}")
    if not tmp.exists() or tmp.read_bytes()[:5] != b"%PDF-":
        raise BuildError("the PDF engine produced no PDF")
    tmp.replace(pdf_out)
    return engine


def build(doc_dir: Path, output: Optional[Path], engine: Optional[str], html_only: bool, keep: bool) -> Path:
    for tool in ("pandoc", "dot"):
        if not shutil.which(tool):
            raise BuildError(f"'{tool}' not found (install pandoc and graphviz)")
    meta, front = read_front(doc_dir)
    build_dir = doc_dir / "build"
    build_dir.mkdir(exist_ok=True)
    n = render_diagrams(doc_dir, build_dir)
    log(f"  DIAG  {n} diagram(s) rendered")
    chapters = chapter_list(doc_dir)
    body, sections = assemble(doc_dir, chapters)
    index_md, n_terms = build_index(load_terms(doc_dir), sections)
    md = build_dir / "book.md"
    md.write_text(front.rstrip() + "\n\n" + body + "\n" + index_md, encoding="utf-8")
    log(f"  BOOK  {len(chapters)} chapter(s), {len(sections)} section(s), {n_terms} index entries")
    footer = meta.get("footer") or meta.get("title", "")
    footer = footer.replace("\\", "\\\\").replace('"', '\\"')
    css = build_dir / "style.css"
    css.write_text((TOOLS / "style.css").read_text(encoding="utf-8").replace("@@FOOTER@@", footer), encoding="utf-8")
    html_out = build_dir / "book.html"
    pandoc_html(md, html_out, css, [build_dir, doc_dir])
    log(f"  HTML  {html_out}")
    if html_only:
        return html_out
    pdf = output or doc_dir / (meta.get("pdf") or (doc_dir.name + ".pdf"))
    used = to_pdf(html_out, pdf, engine)
    log(f"  PDF   {pdf} ({used}, {pdf.stat().st_size // 1024} KiB)")
    if not keep:
        for f in (md, html_out, css):
            f.unlink(missing_ok=True)
    return pdf


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("doc_dir", type=Path, help="directory with 00-front.md and chapters")
    ap.add_argument("-o", "--output", type=Path)
    ap.add_argument("--engine", choices=["chrome", "weasyprint"], default=os.environ.get("PDF_ENGINE") or None)
    ap.add_argument("--html-only", action="store_true", help="stop after the HTML")
    ap.add_argument("--keep-build", action="store_true", help="keep book.md/book.html in DOC_DIR/build")
    a = ap.parse_args(argv)
    if not a.doc_dir.is_dir():
        ap.error(f"{a.doc_dir} is not a directory")
    t0 = _dt.datetime.now()
    try:
        out = build(a.doc_dir.resolve(), a.output, a.engine, a.html_only, a.keep_build)
    except BuildError as exc:
        log(f"md2pdf: {exc}")
        return 1
    log(f"  done in {(_dt.datetime.now() - t0).seconds}s: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
