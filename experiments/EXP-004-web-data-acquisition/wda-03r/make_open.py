"""Open fixtures. The independent closed specs are not needed by this script."""

import html
import io
from pathlib import Path
import pypdfium2 as pdfium
from reportlab.pdfgen.canvas import Canvas
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.lib.utils import ImageReader
from local import check, save, sha

FONT = "Fixture"
W, H = 650, 390
ROOT = Path("open")


def grid(layout, page, count=3, change=False):
    # row, col, row span, col span, value
    if layout == 2:
        values = [
            (1, 1, 2, 1, "Модель"),
            (1, 2, 1, 2, "Выпуск, шт."),
            (2, 2, 1, 1, "2024"),
            (2, 3, 1, 1, "2023"),
        ]
        start = 3
    else:
        values = [
            (1, 1, 1, 1, "Модель"),
            (1, 2, 1, 1, "2023, шт."),
            (1, 3, 1, 1, "2024, шт."),
        ]
        start = 2
    for i in range(count):
        model = f"Тип-{page}{i}"
        if layout == 4 and i == 2:
            model = "Тип-1О"
        if not (layout == 3 and i == 1):
            values.append((start + i, 1, 2 if layout == 3 and i == 0 else 1, 1, model))
        a, b = str(i), str(i + 3)
        if layout == 3 and i == 1:
            b = ""
        if layout == 4:
            if i == 0:
                a = b = "11"
            elif i == 1:
                b = "4 [1]"
            elif i == 2:
                a = "5 [2]"
        if change and i == 1:
            a = "999"
        values.extend([(start + i, 2, 1, 1, a), (start + i, 3, 1, 1, b)])
    if layout == 4:
        values.extend(
            [
                (start + count, 1, 1, 3, "[1] По акту"),
                (start + count + 1, 1, 1, 3, "[2] Перенос"),
            ]
        )
    return values, start


def markup(layout, pages, count=3, change=False):
    parts = ['<!doctype html><html><head><meta charset="utf-8"></head><body>']
    for page in range(1, pages + 1):
        values, start = grid(layout, page, count, change)
        parts.append("<table>")
        for sec, low, high, tag in [
            ("thead", 1, start, "th"),
            ("tbody", start, start + count, "td"),
            ("tfoot", start + count, max(r[0] for r in values) + 1, "td"),
        ]:
            if low >= high:
                continue
            parts.append(f"<{sec}>")
            for y in range(low, high):
                parts.append("<tr>")
                for i, x, rs, cs, text in values:
                    if i == y:
                        parts.append(
                            f'<{tag} rowspan="{rs}" colspan="{cs}">{html.escape(text)}</{tag}>'
                        )
                parts.append("</tr>")
            parts.append(f"</{sec}>")
        parts.append("</table>")
    return ("".join(parts) + "</body></html>").encode()


def pdf(layout, scans, change=False):
    def draw(c, page):
        values, _ = grid(layout, page, change=change)
        c.setFont(FONT, 14)
        for row, col, rs, cs, text in values:
            x = 25 + (col - 1) * 200
            y = H - 25 - (row + rs - 1) * 42
            c.rect(x, y, cs * 200, rs * 42)
            c.drawString(x + 12, y + 15, text)

    out = io.BytesIO()
    c = Canvas(out, pagesize=(W, H), invariant=True)
    for page, scan in enumerate(scans, 1):
        if scan:
            temp = io.BytesIO()
            d = Canvas(temp, pagesize=(W, H), invariant=True)
            draw(d, page)
            d.showPage()
            d.save()
            doc = pdfium.PdfDocument(temp.getvalue())
            img = doc[0].render(scale=3).to_pil().convert("L")
            c.drawImage(ImageReader(img), 0, 0, width=W, height=H)
            doc.close()
        else:
            draw(c, page)
        c.showPage()
    c.save()
    return out.getvalue()


def make():
    check(not Path("freeze.json").exists(), "registered")
    pdfmetrics.registerFont(TTFont(FONT, ".temp/font.ttf"))
    ROOT.mkdir(exist_ok=True)
    m = {}

    def add(layout, kind, b):
        key = layout + "-" + kind
        p = key + (".html" if kind == "html" else ".pdf")
        (ROOT / p).write_bytes(b)
        m[key] = dict(
            layout=layout,
            kind=kind,
            ref=p,
            sha256=sha(b),
            bytes=len(b),
            rights="synthetic_test_only",
        )

    for i in range(1, 5):
        layout = f"O{i}"
        add(layout, "html", markup(i, 2))
        for kind, scans in (
            ("digital", [False, False]),
            ("scan", [True, True]),
            ("mixed", [False, True]),
        ):
            add(layout, kind, pdf(i, scans))
    add("O1-change", "html", markup(1, 2, change=True))
    add("O1-change", "digital", pdf(1, [False, False], change=True))
    for n in (10, 100):
        add(f"stress{n}", "html", markup(1, 1, n))
    save(ROOT / "manifest.json", m)


if __name__ == "__main__":
    make()
