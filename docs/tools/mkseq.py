#!/usr/bin/env python3
"""mkseq.py - render a small text description as an SVG sequence diagram.

Input format (one statement per line; a line starting with '#' is a comment):

    title: Free text, written as an SVG <title>
    participant ID "Label\\nsecond line" [host|ctrl|peer|app|kernel]
    A -> B : message text          solid arrow (request, command, PDU)
    A --> B : message text         dashed arrow (response, event)
    A -> A : message text          self message (local action)
    note ID : text                 note box on the lifeline of ID
    phase : text                   full-width band that names a protocol phase

Column widths are computed from the label lengths, so labels never overlap
arrows of other columns. Only the Python standard library is used.

Usage: mkseq.py FILE.seq > FILE.svg
"""
import re
import sys
from html import escape

FONT = "DejaVu Sans, Liberation Sans, Arial, sans-serif"
COLORS = {
    "": ("#eef3fb", "#4a6fa5"),
    "host": ("#eef3fb", "#4a6fa5"),
    "app": ("#e6f4e6", "#4a8a4a"),
    "kernel": ("#fff4e0", "#b5852b"),
    "ctrl": ("#fdf0e6", "#b5652b"),
    "peer": ("#f1eafa", "#7a5aa5"),
}
MSG_FS, HEAD_FS = 10.5, 11.5
ROW_H, PHASE_H, NOTE_H = 30, 28, 26
MARGIN, MIN_GAP, HEAD_W_MIN = 18, 120, 110


def text_w(s, fs):
    """Rough width of a string in DejaVu Sans (average 0.56 em per glyph)."""
    return len(s) * fs * 0.56


def parse(path):
    title, parts, rows = "", [], []
    for raw in open(path, encoding="utf-8"):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("title:"):
            title = line[6:].strip()
        elif line.startswith("participant "):
            m = re.match(r'participant\s+(\w+)\s+"([^"]*)"\s*(\w*)$', line)
            if not m:
                sys.exit(f"{path}: bad participant line: {line}")
            pid, label, kind = m.groups()
            parts.append((pid, label.split("\\n"), kind))
        elif line.startswith("note "):
            m = re.match(r"note\s+(\w+)\s*:\s*(.*)$", line)
            rows.append(("note", m.group(1), None, m.group(2)))
        elif line.startswith("phase"):
            rows.append(("phase", None, None, line.split(":", 1)[1].strip()))
        else:
            m = re.match(r"(\w+)\s*(-->|->)\s*(\w+)\s*:\s*(.*)$", line)
            if not m:
                sys.exit(f"{path}: cannot parse: {line}")
            a, arrow, b, text = m.groups()
            rows.append(("dash" if arrow == "-->" else "msg", a, b, text))
    ids = [p[0] for p in parts]
    for _, a, b, _ in rows:
        for x in (a, b):
            if x and x not in ids:
                sys.exit(f"{path}: unknown participant {x}")
    return title, parts, rows


def layout(parts, rows):
    """Return x position of each lifeline and the total width."""
    ids = [p[0] for p in parts]
    n = len(ids)
    head_w = [max(HEAD_W_MIN, max(text_w(l, HEAD_FS) for l in p[1]) + 24) for p in parts]
    gaps = [max(MIN_GAP, (head_w[i] + head_w[i + 1]) / 2 + 16) for i in range(n - 1)]
    extra_right = 0.0
    spans = []
    for kind, a, b, text in rows:
        if kind in ("msg", "dash"):
            i, j = sorted((ids.index(a), ids.index(b)))
            if i == j:  # self message: label to the right of the loop
                if i == n - 1:
                    extra_right = max(extra_right, text_w(text, MSG_FS) + 40)
                else:
                    spans.append((i, i + 1, text_w(text, MSG_FS) + 50))
            else:
                spans.append((i, j, text_w(text, MSG_FS) + 24))
    # widen narrow spans first so long spans can reuse the room
    for i, j, need in sorted(spans, key=lambda s: s[1] - s[0]):
        have = sum(gaps[i:j])
        if have < need:
            add = (need - have) / (j - i)
            for k in range(i, j):
                gaps[k] += add
    left = MARGIN + head_w[0] / 2
    # notes centred on a lifeline must fit too
    xs = [left]
    for g in gaps:
        xs.append(xs[-1] + g)
    note_over = 0.0
    for kind, a, _, text in rows:
        if kind == "note":
            k = ids.index(a)
            half = text_w(text, MSG_FS - 1) / 2 + 12
            note_over = max(note_over, half - (xs[k] - MARGIN))
    if note_over > 0:
        xs = [x + note_over for x in xs]
    width = xs[-1] + head_w[-1] / 2 + MARGIN + extra_right
    for kind, a, _, text in rows:
        if kind == "note":
            k = ids.index(a)
            width = max(width, xs[k] + text_w(text, MSG_FS - 1) / 2 + 12 + MARGIN)
    return xs, head_w, width


def render(title, parts, rows):
    ids = [p[0] for p in parts]
    xs, head_w, width = layout(parts, rows)
    max_lines = max(len(p[1]) for p in parts)
    head_h = 14 + 15 * max_lines
    top = MARGIN
    y = top + head_h + 14
    body = []

    def heads(y0):
        out = []
        for (pid, lines, kind), x, w in zip(parts, xs, head_w):
            fill, stroke = COLORS.get(kind, COLORS[""])
            out.append(f'<rect x="{x - w / 2:.1f}" y="{y0}" width="{w:.1f}" height="{head_h}" rx="7" '
                       f'fill="{fill}" stroke="{stroke}" stroke-width="1.2"/>')
            ty = y0 + head_h / 2 - (len(lines) - 1) * 7.5 + 4
            for k, line in enumerate(lines):
                weight = ' font-weight="bold"' if k == 0 else ""
                out.append(f'<text x="{x:.1f}" y="{ty + 15 * k:.1f}" text-anchor="middle" '
                           f'font-size="{HEAD_FS if k == 0 else HEAD_FS - 1.5}"{weight} fill="#1d2b40">{escape(line)}</text>')
        return out

    for kind, a, b, text in rows:
        if kind == "phase":
            y += 6
            body.append(f'<rect x="{MARGIN / 2:.1f}" y="{y:.1f}" width="{width - MARGIN:.1f}" height="{PHASE_H - 8}" '
                        f'fill="#e8eef7" stroke="#c5d3e8" rx="3"/>')
            body.append(f'<text x="{MARGIN:.1f}" y="{y + 14:.1f}" font-size="{MSG_FS}" font-weight="bold" '
                        f'fill="#2c4a75">{escape(text)}</text>')
            y += PHASE_H
        elif kind == "note":
            y += 8
            x = xs[ids.index(a)]
            w = text_w(text, MSG_FS - 1) + 20
            body.append(f'<path d="M{x - w / 2:.1f},{y:.1f} h{w - 8:.1f} l8,8 v{NOTE_H - 14:.1f} h{-w:.1f} z" '
                        f'fill="#fffbe6" stroke="#c9b458"/>')
            body.append(f'<text x="{x:.1f}" y="{y + 13.5:.1f}" text-anchor="middle" font-size="{MSG_FS - 1}" '
                        f'font-style="italic" fill="#4d4520">{escape(text)}</text>')
            y += NOTE_H + 2
        else:
            xa, xb = xs[ids.index(a)], xs[ids.index(b)]
            dashed = kind == "dash"
            color = "#7d8fa8" if dashed else "#3d6299"
            dash = ' stroke-dasharray="5,3"' if dashed else ""
            marker = "url(#arr-d)" if dashed else "url(#arr)"
            y += ROW_H
            if xa == xb:
                body.append(f'<path d="M{xa:.1f},{y - 12:.1f} h28 v12 h-26" fill="none" stroke="{color}" '
                            f'stroke-width="1.3"{dash} marker-end="{marker}"/>')
                body.append(f'<text x="{xa + 34:.1f}" y="{y - 3:.1f}" font-size="{MSG_FS}" fill="#1d1d1f">'
                            f'{escape(text)}</text>')
                y += 6
            else:
                end = xb - 3 if xb > xa else xb + 3
                body.append(f'<line x1="{xa:.1f}" y1="{y:.1f}" x2="{end:.1f}" y2="{y:.1f}" stroke="{color}" '
                            f'stroke-width="1.3"{dash} marker-end="{marker}"/>')
                body.append(f'<text x="{(xa + xb) / 2:.1f}" y="{y - 5:.1f}" text-anchor="middle" '
                            f'font-size="{MSG_FS}" fill="#1d1d1f">{escape(text)}</text>')
    y += 16
    bottom = y
    height = bottom + head_h + MARGIN

    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width:.0f}" height="{height:.0f}" '
           f'viewBox="0 0 {width:.0f} {height:.0f}" font-family="{FONT}">']
    if title:
        out.append(f"<title>{escape(title)}</title>")
    out.append('<defs>'
               '<marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">'
               '<path d="M0,0 L10,5 L0,10 z" fill="#3d6299"/></marker>'
               '<marker id="arr-d" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">'
               '<path d="M0,0 L10,5 L0,10" fill="none" stroke="#7d8fa8" stroke-width="1.5"/></marker></defs>')
    for x in xs:
        out.append(f'<line x1="{x:.1f}" y1="{top + head_h:.1f}" x2="{x:.1f}" y2="{bottom:.1f}" '
                   f'stroke="#9fb3d1" stroke-width="1" stroke-dasharray="4,4"/>')
    out += body
    out += heads(top)
    out += heads(bottom)
    out.append("</svg>")
    return "\n".join(out)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    print(render(*parse(sys.argv[1])))


if __name__ == "__main__":
    main()
