"""Construct open examples and their references directly from the print plan."""

import sys
from html import escape
from io import BytesIO
from pathlib import Path

import pypdfium2
from PIL import Image
from reportlab.lib.utils import ImageReader
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas

from common import ROOT, require, save, sha

FONT_SHA = "b85c38ecea8a7cfb39c24e395a4007474fa5a4fc864f6ee33309eb4948d232d5"
W, H = 804, 312
Y, DY = 61, 36
# Column numbers are one-based physical positions. The labels and associations below
# are authored, independent of the text, table reader or any rule for extraction.
SPEC = {
    "O1": dict(
        title="Линия фасовки",
        tag="article",
        top=[(1, 2, 1, "Модель"), (2, 1, 3, "Выпуск, шт.")],
        second=[(2, "2023"), (3, "2024"), (4, "2025")],
        model=1,
        values=[(2, 2023, 2, "шт."), (3, 2024, 2, "шт.")],
        rows=[
            [
                ("Блок-70", "11", "11", "12"),
                ("Блок-70К", "0", "", "9"),
                ("Блок-71", "—", "7", "3"),
            ],
            [
                ("Вега-15", "5", "н/д", "7"),
                ("Вега-15K", "1", "22", "1"),
                ("Вега-16", "7", "3–5", "6"),
            ],
        ],
    ),
    "O2": dict(
        title="Сменная ведомость",
        tag="section",
        top=[
            (1, 1, 1, "Модель"),
            (2, 1, 1, "Год"),
            (3, 1, 1, "Количество, тыс. шт."),
            (4, 1, 1, "Подразделение"),
        ],
        second=[],
        model=1,
        year=2,
        values=[(3, None, 3, "тыс. шт.")],
        rows=[
            [
                ("Резец А", "2024", "12", "Восток"),
                ("Резец Б", "2023", "1", "Юг"),
                ("Резец В", "2024", "—", "Восток"),
            ],
            [
                ("Резец А", "2023", "0", "Восток"),
                ("Резец Б", "2024", "3", "Север"),
                ("Резец Г", "2023", "н/д", "Север"),
            ],
        ],
    ),
    "O3": dict(
        title="Ведомость сырья",
        tag="main",
        top=[
            (1, 1, 1, "Цех"),
            (2, 1, 1, "Поставка, 2024, шт."),
            (3, 1, 1, "Остаток, 2024, шт."),
            (4, 1, 1, "Модель"),
        ],
        second=[],
        model=4,
        values=[(2, 2024, 2, "шт."), (3, 2024, 3, "шт.")],
        rows=[
            [
                ("I", "1 050", "0", "Лира-24К"),
                ("II", "9", "3", "Лира-24K"),
                ("III", "—", "5", "Лира-25"),
            ],
            [
                ("IV", "2", "6", "Лира-25К"),
                ("V", "5", "4", "Лира-26"),
                ("VI", "", "1", "Лира-26A"),
            ],
        ],
    ),
    "O4": dict(
        title="Раскладка партии",
        tag="div",
        top=[(1, 1, 2, "Выпуск, шт."), (3, 2, 1, "Модель"), (4, 1, 2, "Отгрузка, шт.")],
        second=[(1, "2024"), (2, "2023"), (4, "2023"), (5, "2024")],
        model=3,
        values=[
            (1, 2024, 1, "шт."),
            (2, 2023, 1, "шт."),
            (4, 2023, 4, "шт."),
            (5, 2024, 4, "шт."),
        ],
        rows=[
            [
                ("3", "0", "Блок А", "2", "5"),
                ("8", "9", "Блок Б", "–", "4"),
                ("", "4", "Блок В", "7", "8"),
            ],
            [
                ("7", "0", "Блок Г", "3", "н/д"),
                ("3", "0", "Блок Д", "2", "5"),
                ("7", "2", "Блок Е", "0", "4"),
            ],
        ],
    ),
}
REASONS = {
    "": "empty",
    "—": "dash",
    "–": "dash",
    "3–5": "range",
    "н/д": "not_available",
}


def page(spec, pg):
    tag = spec["tag"]
    records = []
    rows = spec["rows"][pg - 1]
    depth = 1 + bool(spec["second"])
    w = (W - 56) / len(rows[0])
    html = [f"<{tag}><h1>{spec['title']} / {pg}</h1><table><thead><tr>"]
    where = f"/html[1]/body[1]/{tag}[{pg}]/table[1]"

    def put(r, c, t, group, n, i, rs=1, cs=1):
        kind = "th" if group == "thead" else "td"
        html.append(f'<{kind} rowspan="{rs}" colspan="{cs}">{escape(t)}</{kind}>')
        records.append(
            dict(
                text=t,
                pos=[pg, r, c],
                path=f"{where}/{group}[1]/tr[{n}]/{kind}[{i}]",
                page=pg,
                box=[
                    28 + (c - 1) * w,
                    Y + (r - 1) * DY,
                    28 + (c + cs - 1) * w,
                    Y + (r + rs - 1) * DY,
                ],
            )
        )

    for i, (c, rs, cs, t) in enumerate(spec["top"], 1):
        put(1, c, t, "thead", 1, i, rs, cs)
    if depth == 2:
        html.append("</tr><tr>")
        for i, (c, t) in enumerate(spec["second"], 1):
            put(2, c, t, "thead", 2, i)
    html.append("</tr></thead><tbody>")
    for j, row in enumerate(rows, 1):
        html.append("<tr>")
        for c, t in enumerate(row, 1):
            put(depth + j, c, t, "tbody", j, c)
        html.append("</tr>")
    html.append(f"</tbody></table></{tag}>")
    return "".join(html), records


def reference(spec, pages, kind):
    rows = []
    for pg, (_, blocks) in enumerate(pages, 1):
        src = {
            (b["pos"][1], b["pos"][2]): {
                k: b[k]
                for k in (
                    ("path", "text", "pos")
                    if kind == "html"
                    else ("page", "box", "text", "pos")
                )
            }
            for b in blocks
        }
        depth = 1 + bool(spec["second"])
        for i in range(depth + 1, depth + 4):
            for c, year, head, unit in spec["values"]:
                b = src[i, c]
                m = src[i, spec["model"]]
                headers = [src[1, head]] + ([src[2, c]] if depth == 2 else [])
                y = headers[-1] if year else src[i, spec["year"]]
                reason = REASONS.get(b["text"])
                rows.append(
                    dict(
                        page=None if kind == "html" else pg,
                        table=pg,
                        row=i,
                        col=c,
                        model=m["text"],
                        quantity=None if reason else int(b["text"].replace(" ", "")),
                        unit=unit,
                        reason=reason,
                        metric_raw=" / ".join(h["text"] for h in headers),
                        year=year or int(y["text"]),
                        notes=[],
                        context=[
                            dict(role="model", **m),
                            dict(role="quantity", **b),
                            dict(role="unit", **headers[0]),
                            dict(role="year", **y),
                            *[dict(role="metric_raw", **h) for h in headers],
                        ],
                    )
                )
    return rows


def render(spec, pages, scans=None):
    stream = BytesIO()
    p = Canvas(stream, pagesize=(W, H), invariant=1, pageCompression=1)
    for pg, (_, blocks) in enumerate(pages, 1):
        if scans and pg in scans:
            p.drawImage(ImageReader(scans[pg]), 0, 0, width=W, height=H)
        else:
            p.setFont("N", 17)
            p.drawString(28, H - 37, spec["title"] + f" / {pg}")
            p.setFont("N", 13)
            for b in blocks:
                l, t, r, d = b["box"]
                require(
                    pdfmetrics.stringWidth(b["text"], "N", 13) < r - l - 6, "overflow"
                )
                p.setFillColorRGB(
                    *((0.92, 0.95, 0.99) if "/thead" in b["path"] else (1, 1, 1))
                )
                p.rect(l, H - d, r - l, d - t, fill=1)
                p.setFillColorRGB(0, 0, 0)
                p.drawCentredString((l + r) / 2, H - (t + d) / 2 - 4, b["text"])
        p.showPage()
    p.save()
    return stream.getvalue()


def make(out, font):
    require(sha(Path(font).read_bytes()) == FONT_SHA, "font_hash")
    pdfmetrics.registerFont(TTFont("N", font))
    index = {}
    oracle = {}
    preview = Image.new("RGB", (2 * W, 4 * H), "white")
    for i, (layout, spec) in enumerate(SPEC.items()):
        pages = [page(spec, n) for n in (1, 2)]
        html = (
            '<!doctype html><html lang="ru"><head><meta charset="utf-8"></head><body>'
            + "".join(p[0] for p in pages)
            + "</body></html>"
        )
        digital = render(spec, pages)
        with pypdfium2.PdfDocument(digital) as pdf:
            scans = {
                j + 1: p.render(scale=3, grayscale=True).to_pil().copy()
                for j, p in enumerate(pdf)
            }
        for j, img in scans.items():
            preview.paste(img.resize((W, H)), ((j - 1) * W, i * H))
        for kind, buf in [
            ("html", html.encode()),
            ("digital", digital),
            ("scan", render(spec, pages, scans)),
            ("mixed", render(spec, pages, {2: scans[2]})),
        ]:
            key = layout + "-" + kind
            ref = "corpus/" + key + (".html" if kind == "html" else ".pdf")
            path = out / ref
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(buf)
            index[key] = dict(
                kind=kind,
                layout=layout,
                ref=ref,
                sha256=sha(buf),
                bytes=len(buf),
                rights="synthetic_test_only",
                source=dict(
                    url="https://fixture.invalid/" + key, rights="synthetic_test_only"
                ),
            )
            oracle[key] = dict(
                format=kind,
                version=sha(buf),
                filename=ref,
                observations=reference(spec, pages, kind),
            )
    save(out / "manifest.json", index)
    save(out / "gold.json", oracle)
    tmp = ROOT / ".temp"
    tmp.mkdir(exist_ok=True)
    preview.save(tmp / "preview.png")


if __name__ == "__main__":
    make(Path(sys.argv[1]), sys.argv[2])
