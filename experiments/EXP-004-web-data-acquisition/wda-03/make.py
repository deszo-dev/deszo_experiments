"""Author fixtures and labels from typesetting instructions, never from a parser result."""

import io
import random
import secrets
import subprocess
from html import escape
from urllib.parse import urljoin

from PIL import Image
from pypdf import PdfReader, PdfWriter
from reportlab.lib.utils import ImageReader
from reportlab.pdfbase import pdfmetrics as fm
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas

from common import Path, check, imports, save, seal, sha

# container, heading, labels, table axis (m=model, a=area, y=year), depth,
# margin, pitch, page width, row height, physical rotation, narrow second column, duplicate overlay
layouts = [
    ("section", "Склад деталей", "Запас", "myy", 1, 30, 83, 562, 35, 0, False, False),
    ("article", "План ремонта", "Ремонт", "amyy", 2, 26, 115, 650, 37, 0, True, False),
    ("div", "Сводка поставок", "Поставка", "yym", 2, 52, 84, 550, 41, 90, False, False),
    ("main", "Опытная партия", "Партия", "myya", 1, 39, 117, 625, 33, 0, True, True),
    (
        "article",
        "Ведомость смены",
        "Выпуск",
        "myyy",
        2,
        34,
        85,
        626,
        37,
        0,
        False,
        False,
    ),
    ("section", "Обменный фонд", "Резерв", "amy", 1, 46, 115, 562, 39, 90, True, False),
    ("div", "Парк оснастки", "Баланс", "yyma", 2, 32, 103, 652, 34, 0, False, False),
    ("article", "Заказ участка", "Заказ", "ym", 1, 71, 120, 545, 42, 0, True, False),
    (
        "section",
        "Серия испытаний",
        "Тест",
        "ayym",
        2,
        27,
        87,
        635,
        40,
        90,
        False,
        False,
    ),
    ("div", "Резерв цеха", "Наличие", "mayy", 1, 51, 114, 665, 36, 0, True, False),
    (
        "section",
        "Отгрузка со склада",
        "Отгрузка",
        "yyym",
        2,
        33,
        91,
        597,
        43,
        0,
        False,
        False,
    ),
    ("article", "Материалы линии", "Расход", "yma", 1, 48, 120, 591, 37, 0, True, True),
]


def build(i, rand, preview):
    tag, title, unit, axis, depth, x0, y0, w, rh, rot, split, overlay = layouts[i]
    lid = f"D{i + 1}" if i < 4 else f"B{i - 3}"
    h = y0 + rh * (depth + 2) + 67
    weights = [{"m": 1.38, "a": 1.0, "y": 1.08}[k] for k in axis]
    x = [
        x0 + round((w - 2 * x0) * sum(weights[:c]) / sum(weights))
        for c in range(len(axis) + 1)
    ]
    num = rand.randint(14, 89)
    year = rand.randint(2015, 2023)
    code = rand.choice(
        ["Лира", "Вега", "Ротор", "Спектр", "Конус", "Сокол", "Блок", "Вектор"]
    )
    url = f"https://fixture.invalid/{lid}/index.html"
    base = urljoin(url, "docs/")
    html = [
        '<!doctype html><html lang="ru"><head><meta charset="utf-8"><base href="docs/"><title>Архив</title></head><body>',
        '<p hidden>Подмена 909</p><p style="display:none">Скрыто</p><script>throw Error(1)</script>',
    ]
    specs = []
    for pg in [1, 2]:
        name = f"{code}-{num}" + ("К" if pg == 2 else "")
        quantity = rand.randint(1, 19)
        values = (
            [quantity, quantity, quantity + 1]
            if pg == 1
            else [0, "", rand.randint(2, 8)]
        )
        note = "* По учёту на конец года"
        # Author the printed hierarchy, labels and relationships directly.
        cells = []
        rel = []
        parents = {}
        for c, k in enumerate(axis):
            if k == "y":
                j = c - axis.index("y")
                if depth == 2:
                    if not j:
                        cells.append((0, c, 1, axis.count("y"), unit + ", шт."))
                    cells.append((1, c, 1, 1, str(year + j)))
                    parents[c] = [(0, axis.index("y")), (1, c)]
                else:
                    cells.append((0, c, 1, 1, f"{year + j}, шт."))
                    parents[c] = [(0, c)]
            else:
                cells.append((0, c, depth, 1, {"m": "Модель", "a": "Участок"}[k]))
                parents[c] = [(0, c)]
        for c, k in enumerate(axis):
            value = (
                values[c - axis.index("y")]
                if k == "y"
                else (name if k == "m" else ("Юг" if pg == 1 else "Север"))
            )
            cells.append((depth, c, 1, 1, str(value)))
            for r0, c0 in parents[c]:
                rel.append([[pg, depth + 1, c + 1], [pg, r0 + 1, c0 + 1]])
        cells.append((depth + 1, 0, 1, len(axis), note))
        intro = [
            ("heading", title + f" / {pg}", x0, 35, 19),
            ("list", "Отдел  " + str(num), x0, 62, 13),
            (
                "list",
                "Лист " + str(pg),
                w // 2 if not split else x0,
                62 if not split else 86,
                13,
            ),
        ]
        # Non-breaking space in HTML, same visual width in the paired printed version.
        link = "../info.html#ref" if pg == 1 else "#ref"
        caption = "Справка"
        target = urljoin(base, link)
        html.append(
            f'<{tag} id="s{pg}"><h1>{intro[0][1]}</h1><ul><li>Отдел  {num}</li><li>Лист&nbsp;{pg}</li></ul><table>'
        )
        scope = f"/html[1]/body[1]/{tag}[{pg}]"
        hb = [
            dict(
                kind=k,
                text=t if j != 2 else t.replace(" ", "\xa0"),
                path=scope + ("/h1[1]" if j == 0 else f"/ul[1]/li[{j}]"),
            )
            for j, (k, t, *_) in enumerate(intro)
        ]
        pb = [
            dict(
                kind=k,
                text=t,
                page=pg,
                box=[
                    x,
                    by - 0.75 * sz,
                    round(x + fm.stringWidth(t, "F", sz), 2),
                    by + 0.25 * sz,
                ],
            )
            for k, t, x, by, sz in intro
        ]
        for r in range(depth + 2):
            group, n, cell = (
                ("thead", r + 1, "th")
                if r < depth
                else ("tbody", 1, "td")
                if r == depth
                else ("tfoot", 1, "td")
            )
            if n == 1:
                html.append(f"<{group}>")
            html.append("<tr>")
            for idx, (_, c, rs, cs, t) in enumerate(
                sorted(el for el in cells if el[0] == r), 1
            ):
                kind = "header" if r < depth else "cell" if r == depth else "footnote"
                obj = dict(kind=kind, pos=[pg, r + 1, c + 1], span=[rs, cs], text=t)
                hb.append(
                    dict(obj, path=f"{scope}/table[1]/{group}[1]/tr[{n}]/{cell}[{idx}]")
                )
                pb.append(
                    dict(
                        obj,
                        page=pg,
                        box=[x[c], y0 + r * rh, x[c + cs], y0 + (r + rs) * rh],
                    )
                )
                html.append(
                    f'<{cell} rowspan="{rs}" colspan="{cs}">{escape(t)}</{cell}>'
                )
            html.append("</tr>")
            if r >= depth - 1:
                html.append(f"</{group}>")
        html.append(f'</table><a href="{link}">{caption}</a></{tag}>')
        hb.append(
            dict(
                kind="link",
                text=caption,
                path=scope + "/a[1]",
                href=link,
                target=target,
            )
        )
        pb.append(
            dict(
                kind="link",
                text=caption,
                page=pg,
                box=[x0, h - 42, x0 + 69, h - 23],
                target=target,
                href=target,
            )
        )
        specs.append((intro, hb, pb, rel))
    html.append("</body></html>")
    root = Path("corpus") / lid
    root.mkdir(exist_ok=True, parents=True)
    (root / "html.html").write_bytes("".join(html).encode())

    def page(pg, bitmap=None, invisible=False):
        buf = io.BytesIO()
        c = Canvas(
            buf, pagesize=(h, w) if rot else (w, h), invariant=1, pageCompression=1
        )
        if rot:
            c.transform(0, 1, -1, 0, h, 0)
        intro, _, pb, _ = specs[pg - 1]

        def label(t, x, y, fs, hidden=False):
            if hidden:
                c.saveState()
            tx = c.beginText(x, h - y)
            tx.setFont("F", fs)
            if hidden:
                tx.setTextRenderMode(3)
            tx.textOut(t)
            c.drawText(tx)
            if hidden:
                c.restoreState()

        if bitmap:
            c.drawImage(ImageReader(bitmap), 0, 0, width=w, height=h)
        else:
            c.setFillColorRGB(0.06, 0.18, 0.29)
            for _, t, xp, y, fs in intro:
                label(t, xp, y, fs)
            for o in pb[3:-1]:
                l, t, r, b = o["box"]
                fs = 14 if o["kind"] == "cell" else 12
                width = fm.stringWidth(o["text"], "F", fs)
                check(width < r - l - 7, "overflow")
                if o["kind"] == "header":
                    c.setFillColorRGB(0.89, 0.94, 0.98)
                    c.rect(l, h - b, r - l, b - t, stroke=0, fill=1)
                c.setStrokeColorRGB(0.13, 0.23, 0.33)
                c.setLineWidth(0.85)
                c.rect(l, h - b, r - l, b - t)
                c.setFillColorRGB(0.03, 0.08, 0.12)
                if o["text"]:
                    xp = l + (r - l - width) / 2
                    yp = (t + b) / 2 + 0.34 * fs
                    label(o["text"], xp, yp, fs)
                    if invisible:
                        label(o["text"], xp, yp, fs, True)
            c.setFillColorRGB(0, 0.35, 0.55)
            label(caption, x0, h - 28, 13)
            c.linkURL(pb[-1]["target"], (x0, 23, x0 + 69, 42), relative=1, thickness=0)
        c.showPage()
        c.save()
        p = PdfReader(buf).pages[0]
        if rot:
            p.rotate(90)
        return p

    def write(kind, pages):
        doc = PdfWriter()
        for p in pages:
            doc.add_page(p)
        doc.write(str(root / (kind + ".pdf")))

    write("digital", [page(1), page(2)])
    png = Path(".temp") / lid
    subprocess.run(
        ["pdftoppm", "-r", "216", "-gray", "-png", str(root / "digital.pdf"), str(png)],
        check=True,
    )
    scans = []
    for pg in [1, 2]:
        im = Image.open(f"{png}-{pg}.png")
        check(im.size == (w * 3, h * 3), "render_size")
        view = im.convert("RGB")
        view.thumbnail((535, 295))
        preview.paste(view, ((pg - 1) * 550 + 4, (i % 4) * 306 + 4))
        scans.append(page(pg, im))
    write("scan", scans)
    write("mixed", [page(1, invisible=overlay), scans[1]])
    source = dict(
        origin="EXP-004 / WDA-03 / synthetic",
        rights="synthetic_test_only",
        url=url,
        final=url,
        retrieved_at=None,
        published_at=None,
    )
    for kind in ["html", "digital", "scan", "mixed"]:
        path = root / (kind + (".html" if kind == "html" else ".pdf"))
        m = dict(
            id=lid + "-" + kind,
            layout=lid,
            kind=kind,
            split="dev" if i < 4 else "blind",
            document_id="owned-" + lid,
            ref=path.as_posix(),
            source=source,
            **seal(path.read_bytes()),
        )
        blocks = []
        for pg, (_, hb, pb, _) in enumerate(specs, 1):
            for b in hb if kind == "html" else pb:
                if b["kind"] == "link" and (
                    kind == "scan" or (pg == 2 and kind == "mixed")
                ):
                    b = dict(b, kind="text")
                    del b["href"], b["target"]
                blocks.append(b)
        yield (
            m,
            dict(
                blocks=blocks,
                relations=specs[0][3] + specs[1][3],
                rows=[[1, depth + 1], [2, depth + 1]],
                duplicate=overlay and kind == "mixed",
                abstain=dict(quote="Справка", reason="ambiguous"),
            ),
        )


def main():
    check(not Path("freeze.json").exists(), "use a new empty run directory")
    fm.registerFont(TTFont("F", ".temp/font.ttf"))
    seed = Path(".temp/seed")
    if not seed.exists():
        seed.write_bytes(secrets.token_bytes(32))
    rand = random.Random(seed.read_bytes())
    manifest = imports()
    gold = {"dev": {}, "blind": {}}
    for i in range(len(layouts)):
        if not i % 4:
            preview = Image.new("RGB", (1100, 1224), "#a9bbc7")
        for m, g in build(i, rand, preview):
            manifest[m["id"]] = m
            gold[m["split"]][m["id"]] = dict(version=m["sha256"], **g)
        if i % 4 == 3:
            preview.save(".temp/preview" + str(i // 4) + ".png")
    save("manifest.json", manifest)
    save("gold/dev.json", gold["dev"])
    save(".temp/blind.json", gold["blind"])
    save(
        "freeze.json",
        {
            k: sha(Path(p).read_bytes())
            for k, p in [
                ("manifest", "manifest.json"),
                ("dev", "gold/dev.json"),
                ("blind", ".temp/blind.json"),
                ("seed", seed),
            ]
        },
    )


if __name__ == "__main__":
    main()
