"""Typeset one table per page. Coordinates come from the drawing instructions.

No parser or candidate output is used to define labels or geometries. In the HTML
variant the order of siblings is fixed by the same authored grid, not by OCR.
"""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import tempfile
from dataclasses import dataclass, field
from html import escape
from pathlib import Path
from urllib.parse import urljoin

from PIL import Image
from pypdf import PdfReader, PdfWriter
from reportlab.lib.utils import ImageReader
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas

FONT = "b85c38ecea8a7cfb39c24e395a4007474fa5a4fc864f6ee33309eb4948d232d5"
RIGHTS = "synthetic_test_only"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, error):
    if not ok:
        raise ValueError(error)


def save(path, data):
    path.write_bytes(
        (
            json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            + "\n"
        ).encode()
    )


@dataclass
class Sheet:
    title: str
    heads: list  # A string spans all header rows. Tuples (parent, child) group adjacent columns.
    body: list
    foot: list = field(default_factory=list)
    # Key (1-based body row, 1-based column). None in body means covered by a rowspan.
    spans: dict = field(default_factory=dict)
    # The marked cell alone gets a note, not the adjacent values.
    notes: dict = field(default_factory=dict)
    link: str = ""
    pitch: int = 36
    margin: int = 28
    tag: str = "section"
    hidden: dict = field(default_factory=dict)
    caption: str = ""
    # Explicit controls for selection/abstention, never written to a source file.
    targets: list = field(default_factory=list)

    @property
    def depth(self):
        return 2 if any(isinstance(h, tuple) for h in self.heads) else 1

    def cells(self, table):
        result, relations, notes = [], [], []
        parents = {}

        def add(text, row, col, kind, rs=1, cs=1):
            pos = [table, row, col]
            result.append(dict(text=text, pos=pos, span=[rs, cs], kind=kind))
            return pos

        for ci, h in enumerate(self.heads, 1):
            if isinstance(h, tuple):
                if (
                    ci == 1
                    or not isinstance(self.heads[ci - 2], tuple)
                    or self.heads[ci - 2][0] != h[0]
                ):
                    n = 1
                    for other in self.heads[ci:]:
                        if not isinstance(other, tuple) or other[0] != h[0]:
                            break
                        n += 1
                    top = add(h[0], 1, ci, "header", cs=n)
                parents[ci] = [top, add(h[1], 2, ci, "header")]
            else:
                parents[ci] = [add(h, 1, ci, "header", rs=self.depth)]
        covered = set()
        for ri, values in enumerate(self.body, 1):
            require(len(values) == len(self.heads), "row_len")
            for ci, value in enumerate(values, 1):
                require(((ri, ci) in covered) == (value is None), "span")
                if value is None:
                    continue
                rs = self.spans.get((ri, ci), 1)
                require(ri + rs - 1 <= len(self.body), "span_length")
                covered.update((q, ci) for q in range(ri + 1, ri + rs))
                pos = add(value, ri + self.depth, ci, "cell", rs=rs)
                relations.extend([[pos, p] for p in parents[ci]])
                if (ri, ci) in self.notes:
                    num = self.notes[ri, ci]
                    require(1 <= num <= len(self.foot), "note_id")
                    notes.append([pos, [table, self.depth + len(self.body) + num, 1]])
        for i, note in enumerate(self.foot, 1):
            add(
                note, self.depth + len(self.body) + i, 1, "footnote", cs=len(self.heads)
            )
        result.sort(key=lambda o: o["pos"])
        return result, relations, notes


def width(text, size):
    return max(pdfmetrics.stringWidth(line, "Noto", size) for line in text.split("\n"))


def size(cell):
    return 13 if cell["kind"] == "cell" else 11.5


def compose(sheet, t, base, tag_index):
    grid, relations, notes = sheet.cells(t)
    x0, pitch = sheet.margin, sheet.pitch
    x = [x0]
    for j in range(1, len(sheet.heads) + 1):
        col_width = max(
            width(b["text"], size(b)) / b["span"][1]
            for b in grid
            if b["pos"][2] <= j < b["pos"][2] + b["span"][1]
        )
        x.append(x[-1] + max(90, round(24 + col_width)))
    title = sheet.title
    right = max(width(title, 17), width(sheet.caption, 12), 450)
    if x[-1] - x0 < right:
        x = [x0 + round((v - x0) * right / (x[-1] - x0)) for v in x]
    y0 = 73 if sheet.caption else 56
    w = x[-1] + x0
    height = (
        y0
        + pitch * (len(sheet.body) + sheet.depth + len(sheet.foot))
        + (58 if sheet.link else 28)
    )
    require(w <= 1200, "page_too_wide")
    path = f"/html[1]/body[1]/{sheet.tag}[{tag_index}]"
    hb = [dict(kind="heading", path=path + "/h1[1]", text=title)]
    pb = [
        dict(
            kind="heading",
            text=title,
            page=t,
            box=[x0, 33 - 17 * 0.75, round(x0 + width(title, 17), 2), 33 + 17 * 0.25],
        )
    ]
    html = [f"<{sheet.tag}><h1>{escape(title)}</h1><table>"]
    if sheet.caption:
        hb.append(
            dict(kind="text", path=path + "/table[1]/caption[1]", text=sheet.caption)
        )
        pb.append(
            dict(
                kind="text",
                page=t,
                text=sheet.caption,
                box=[x0, 44, round(x0 + width(sheet.caption, 12), 2), 56],
            )
        )
        html.append(f"<caption>{escape(sheet.caption)}</caption>")
    for group, tag, n, start in (
        ("thead", "th", sheet.depth, 0),
        ("tbody", "td", len(sheet.body), sheet.depth),
        ("tfoot", "td", len(sheet.foot), sheet.depth + len(sheet.body)),
    ):
        if not n:
            continue
        html.append(f"<{group}>")
        for index in range(1, n + 1):
            r = start + index
            html.append("<tr>")
            for k, b in enumerate((z for z in grid if z["pos"][1] == r), 1):
                c = b["pos"][2]
                rs, cs = b["span"]
                hb.append(
                    dict(b, path=f"{path}/table[1]/{group}[1]/tr[{index}]/{tag}[{k}]")
                )
                box = [
                    x[c - 1],
                    y0 + (r - 1) * pitch,
                    x[c + cs - 1],
                    y0 + (r - 1 + rs) * pitch,
                ]
                pb.append(dict(b, page=t, box=box))
                hidden = sheet.hidden.get((index, c)) if group == "tbody" else None
                insertion = f"<span hidden>{escape(hidden)}</span>" if hidden else ""
                html.append(
                    f'<{tag} rowspan="{rs}" colspan="{cs}">{insertion}{escape(b["text"])}</{tag}>'
                )
            html.append("</tr>")
        html.append(f"</{group}>")
    html.append("</table>")
    if sheet.link:
        target = urljoin(base, sheet.link)
        label = "Справка"
        html.append(f'<a href="{escape(sheet.link)}">{label}</a>')
        hb.append(
            dict(
                kind="link",
                text=label,
                path=path + "/a[1]",
                href=sheet.link,
                target=target,
            )
        )
        pb.append(
            dict(
                kind="link",
                text=label,
                page=t,
                box=[x0, height - 38, x0 + 60, height - 19],
                href=target,
                target=target,
            )
        )
    html.append(f"</{sheet.tag}>")
    return dict(
        html="".join(html),
        web=hb,
        paper=pb,
        relations=relations,
        notes=notes,
        w=w,
        h=height,
    )


def page(layout, image=None):
    buf = io.BytesIO()
    h, w = layout["h"], layout["w"]
    c = Canvas(buf, pagesize=(w, h), invariant=1, pageCompression=1)
    if image is not None:
        c.drawImage(ImageReader(image), 0, 0, width=w, height=h)
    else:
        for obj in layout["paper"]:
            l, t, r, b = obj["box"]
            kind = obj["kind"]
            text = obj["text"]
            c.setFillColorRGB(0.04, 0.12, 0.19)
            if "pos" in obj:
                if kind == "header":
                    c.setFillColorRGB(0.875, 0.936, 0.953)
                    c.rect(l, h - b, r - l, b - t, stroke=0, fill=1)
                c.setStrokeColorRGB(0.12, 0.235, 0.30)
                c.setLineWidth(0.86)
                c.rect(l, h - b, r - l, b - t, stroke=1, fill=0)
                c.setFillColorRGB(0.03, 0.075, 0.11)
                fs = size(obj)
                lines = text.split("\n")
                require(
                    width(text, fs) < r - l - 8 and fs * 1.2 * len(lines) < b - t,
                    "overflow",
                )
                c.setFont("Noto", fs)
                for i, line in enumerate(lines):
                    ofs = (i - (len(lines) - 1) / 2) * fs * 1.2
                    c.drawCentredString(
                        (l + r) / 2, h - (t + b) / 2 - fs * 0.34 - ofs, line
                    )
            else:
                if kind == "link":
                    c.setFillColorRGB(0.02, 0.32, 0.47)
                    c.linkURL(obj["target"], (l, h - b, r, h - t), thickness=0)
                fs = 17 if kind == "heading" else 12
                c.setFont("Noto", fs)
                c.drawString(l, h - b + fs * 0.25, text)
    c.showPage()
    c.save()
    return PdfReader(buf).pages[0]


def pdf(path, pages):
    writer = PdfWriter()
    for p in pages:
        writer.add_page(p)
    with path.open("wb") as f:
        writer.write(f)


def build(out, font, groups, stage, label):
    require(not out.exists(), "output must be a new directory")
    require(sha(font.read_bytes()) == FONT, "font_hash")
    pdfmetrics.registerFont(TTFont("Noto", str(font)))
    out.mkdir(parents=True)
    manifest, gold = {}, {}
    for lid, (sheets, kinds) in groups.items():
        folder = out / "corpus" / lid
        folder.mkdir(parents=True)
        base = "https://fixture.invalid/" + lid + "/index.html"
        layouts = [
            compose(s, t, base, sum(other.tag == s.tag for other in sheets[:t]))
            for t, s in enumerate(sheets, 1)
        ]
        html = (
            '<!doctype html><html lang="ru"><head><meta charset="utf-8"><title>Ведомость</title>'
            "<style>body{font:16px Arial,sans-serif;color:#142938;margin:32px}table{border-collapse:collapse}"
            "th,td{white-space:pre-wrap;padding:8px 16px;text-align:center;border:1px solid #253b49}"
            "th{background:#e0f0f3}caption{padding:8px;text-align:left}h1{font-size:23px}"
            "a{display:inline-block;margin:14px 0}</style></head><body>"
            + "".join(l["html"] for l in layouts)
            + "</body></html>"
        )
        (folder / "html.html").write_bytes(html.encode())
        orig = [page(l) for l in layouts]
        pdf(folder / "digital.pdf", orig)
        if "scan" in kinds:
            with tempfile.TemporaryDirectory() as tmp:
                prefix = Path(tmp) / "page"
                subprocess.run(
                    [
                        "pdftoppm",
                        "-r",
                        "216",
                        "-gray",
                        "-png",
                        str(folder / "digital.pdf"),
                        str(prefix),
                    ],
                    check=True,
                )
                scans = []
                for i, layout in enumerate(layouts, 1):
                    with Image.open(f"{prefix}-{i}.png") as img:
                        require(
                            img.size == (layout["w"] * 3, layout["h"] * 3), "renderer"
                        )
                        scans.append(page(layout, img))
                pdf(folder / "scan.pdf", scans)
                pdf(folder / "mixed.pdf", [orig[0], *scans[1:]])
        for kind in kinds:
            p = folder / (kind + (".html" if kind == "html" else ".pdf"))
            data = p.read_bytes()
            key = lid + "-" + kind
            m = dict(
                id=key,
                kind=kind,
                layout=lid,
                ref=p.relative_to(out).as_posix(),
                bytes=len(data),
                sha256=sha(data),
                document_id="owned-" + lid,
                rights=RIGHTS,
                source=dict(
                    origin=f"EXP-004 / WDA-{stage} / synthetic",
                    url=base,
                    final=base,
                    retrieved_at=None,
                    published_at=None,
                    rights=RIGHTS,
                ),
            )
            manifest[key] = m
            gold[key] = dict(version=m["sha256"], **label(sheets, layouts, kind, m))
    save(out / "manifest.json", manifest)
    save(out / "gold.json", gold)
    return manifest, gold
