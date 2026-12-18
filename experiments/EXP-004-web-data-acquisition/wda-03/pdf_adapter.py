"""Coordinate adapters. Tables are detected by pdfplumber, never the source layout."""

import io
from functools import lru_cache


def validate(data):
    if not data.startswith(b"%PDF-"):
        raise ValueError("mime_mismatch")
    if b"%%EOF" not in data[-1024:]:
        raise ValueError("damaged_pdf")
    from pypdf import PdfReader

    try:
        doc = PdfReader(io.BytesIO(data), strict=True)
        if doc.is_encrypted:
            raise PermissionError("password_required")
        pages = []
        for i, p in enumerate(doc.pages, 1):
            x, y, r, t = map(float, p.cropbox)
            rot = p.rotation % 360
            # PDF -> visible points. u=a*x+c*y+e, v=b*x+d*y+f.
            matrix = {
                0: [1, 0, 0, -1, -x, t],
                90: [0, 1, 1, 0, -y, -x],
                180: [-1, 0, 0, 1, r, -y],
                270: [0, -1, -1, 0, t, r],
            }[rot]
            if p.user_unit != 1 or list(p.cropbox) != list(p.mediabox) or x or y:
                raise ValueError("unsupported_crop_or_unit")
            pages.append(
                dict(
                    page=i,
                    rotation=rot,
                    crop=[x, y, r, t],
                    matrix=matrix,
                    scale=1,
                    dpi=None,
                )
            )
        return pages
    except (ValueError, PermissionError):
        raise
    except Exception as exc:
        raise ValueError("damaged_pdf") from exc


def transform(box, meta):
    a, b, c, d, e, f = meta["matrix"]
    pts = [(a * x + c * y + e, b * x + d * y + f) for x, y in (box[:2], box[2:])]
    return [min(pt[i] for pt in pts) for i in (0, 1)] + [
        max(pt[i] for pt in pts) for i in (0, 1)
    ]


def coords(obj):
    return [round(float(obj[k]), 3) for k in ("x0", "top", "x1", "bottom")]


def inside(b, outer):
    return (
        outer[0] <= (b[0] + b[2]) / 2 <= outer[2]
        and outer[1] <= (b[1] + b[3]) / 2 <= outer[3]
    )


@lru_cache
def tesseract():
    import tesserocr

    return tesserocr.PyTessBaseAPI(
        path=".temp/tessdata", lang="rus+eng", oem=tesserocr.OEM.LSTM_ONLY
    )


def raster(p, meta):
    import cv2
    import numpy as np
    from PIL import ImageDraw
    from tesserocr import PSM

    cv2.setNumThreads(1)
    api = tesseract()
    api.ClearAdaptiveClassifier()
    img = p.to_image(resolution=216, antialias=True).original.convert("L")
    meta.update(scale=3, dpi=216)
    bitmap = cv2.threshold(np.asarray(img), 145, 255, cv2.THRESH_BINARY_INV)[1]
    cfg = {}
    raw = {"edges": {}, "ocr": []}
    for direction, size in [("vertical", (1, 46)), ("horizontal", (75, 1))]:
        kernel = cv2.getStructuringElement(cv2.MORPH_RECT, size)
        mask = cv2.morphologyEx(bitmap, cv2.MORPH_OPEN, kernel)
        contours = cv2.findContours(mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)[0]
        rects = [cv2.boundingRect(c) for c in contours]
        raw["edges"][direction] = rects
        lines = []
        for x, y, w, h in rects:
            l, t, r, b = x / 3, y / 3, (x + w) / 3, (y + h) / 3
            if w < h:
                l = r = (l + r) / 2
            else:
                t = b = (t + b) / 2
            lines.append(
                dict(
                    x0=l,
                    x1=r,
                    top=t,
                    bottom=b,
                    width=r - l,
                    height=b - t,
                    object_type="line",
                )
            )
        cfg[direction + "_strategy"] = "explicit"
        cfg["explicit_" + direction + "_lines"] = lines
    tabs = (
        p.find_tables(cfg) if all(len(rs) >= 2 for rs in raw["edges"].values()) else []
    )

    def cell(box):
        x, y, r, b = [round(q * 3) for q in box]
        crop = img.crop((x + 5, y + 5, r - 5, b - 5))
        if crop.getextrema()[0] > 170:
            return ""
        api.SetPageSegMode(PSM.SINGLE_LINE)
        api.SetImage(crop)
        s = api.GetUTF8Text()
        raw["ocr"].append(
            dict(crop=[x + 5, y + 5, r - 5, b - 5], text=s, tsv=api.GetTSVText(0))
        )
        return s.strip()

    texts = {box: cell(box) for table in tabs for box in table.cells}
    draw = ImageDraw.Draw(img)
    for tab in tabs:
        l, t, r, b = tab.bbox
        draw.rectangle((l * 3 - 6, t * 3 - 6, r * 3 + 6, b * 3 + 6), fill=255)
    api.SetPageSegMode(PSM.SPARSE_TEXT)
    api.SetImage(img)
    raw["outside"] = api.GetTSVText(0)
    words = []
    for line in raw["outside"].splitlines():
        fields = line.split("\t", 11)
        if len(fields) == 12 and fields[0] == "5" and fields[-1].strip():
            x, y, w, h = map(int, fields[6:10])
            words.append(
                (fields[-1], [x / 3, y / 3, (x + w) / 3, (y + h) / 3], fields[1:5])
            )
    return tabs, texts, group(words), raw


def group(words):
    out = []
    for text, box, key in words:
        if (
            out
            and key == out[-1][2]
            and abs(out[-1][1][1] - box[1]) < 6
            and box[0] - out[-1][1][2] < 28
        ):
            last = out[-1]
            last[0] += " " + text
            last[1] = [f(a, b) for f, a, b in zip([min, min, max, max], last[1], box)]
        else:
            out.append([text, box, key])
    return [(t, b) for t, b, _ in out]


def grid(table, pg, tid, texts):
    xs = sorted({k for b in table.cells for k in (b[0], b[2])})
    ys = sorted({k for b in table.cells for k in (b[1], b[3])})
    out = []
    for box in sorted(table.cells, key=lambda b: (b[1], b[0])):
        x, y, r, b = box
        row, col = ys.index(y) + 1, xs.index(x) + 1
        rs, cs = ys.index(b) + 1 - row, xs.index(r) + 1 - col
        out.append(
            dict(
                page=pg,
                box=list(box),
                pos=[tid, row, col],
                span=[rs, cs],
                text=texts[box],
            )
        )
    # Conservative profile: a labelled first row, optional grouped years, and a marked full-width note.
    top = [b for b in out if b["pos"][1] == 1]
    headed = any(b["text"] == "Модель" for b in top)
    depth = max((b["span"][0] for b in top), default=0) if headed else 0
    for b in out:
        b["kind"] = (
            "header"
            if b["pos"][1] <= depth
            else "footnote"
            if b["span"][1] == len(xs) - 1 and b["text"].startswith("*")
            else "cell"
        )
    return out


def plumber(data, meta, mode):
    import pdfplumber

    blocks = []
    raw = []
    losses = []
    tid = 0
    with pdfplumber.open(io.BytesIO(data)) as doc:
        for orig, page in zip(doc.pages, meta, strict=True):
            pg = page["page"]
            p = orig.dedupe_chars()
            count = len(orig.chars) - len(p.chars)
            usable = sum(c["text"].isalnum() for c in p.chars) >= 12 and all(
                "\ufffd" not in c["text"] for c in p.chars
            )
            ocr = mode == "all" or (mode == "select" and not usable)
            page.update(duplicate_glyphs=count, usable_layer=usable, ocr=ocr)
            links = [
                dict(href=a["uri"], target=a["uri"], box=coords(a))
                for a in orig.hyperlinks
            ]
            native = dict(
                text=orig.extract_text(),
                words=orig.extract_words(),
                links=links,
                rects=[coords(b) for b in orig.rects],
                tables=[],
            )
            if ocr:
                tabs, texts, lines, extra = raster(p, page)
                native.update(extra)
                losses.append("ocr_unverified")
            else:
                if not usable:
                    losses.append("no_text_layer:" + str(pg))
                tabs = p.find_tables()
                texts = {}
                for tab in tabs:
                    data_matrix = tab.extract()
                    for row, vals in zip(tab.rows, data_matrix):
                        for box, val in zip(row.cells, vals):
                            if box is not None:
                                texts[box] = val
                words = [
                    (w["text"], coords(w), 0)
                    for w in p.extract_words(keep_blank_chars=True)
                    if not any(inside(coords(w), tab.bbox) for tab in tabs)
                ]
                lines = group(words)
            content = []
            for tab in tabs:
                tid += 1
                native["tables"].append(dict(cells=tab.cells, matrix=tab.extract()))
                content.extend(grid(tab, pg, tid, texts))
            for s, b in lines:
                ann = next((a for a in links if inside(b, a["box"])), None)
                if ann:
                    content.append(dict(kind="link", page=pg, text=s, **ann))
                else:
                    kind = "text"
                    if tabs and b[3] < tabs[0].bbox[1]:
                        kind = (
                            "heading"
                            if not any(c["kind"] == "heading" for c in content)
                            else "list"
                        )
                    content.append(dict(kind=kind, page=pg, text=s, box=b))
            for ann in links:
                if not any(
                    b.get("target") == ann["target"] and b["box"] == ann["box"]
                    for b in content
                ):
                    content.append(dict(kind="link", page=pg, text="", **ann))
            if not tabs and lines:
                losses.append("no_table_grid:" + str(pg))
            # An OCR baseline can differ by a few points between columns.
            pending = sorted(content, key=lambda b: b["box"][1])
            while pending:
                top = pending[0]["box"][1]
                line = [b for b in pending if b["box"][1] <= top + 4]
                blocks.extend(sorted(line, key=lambda b: b["box"][0]))
                pending = pending[len(line) :]
            raw.append(native)
    return raw, blocks, losses


def pdfium(raw, meta):
    if isinstance(raw, dict):
        raise ValueError(raw["error"])
    blocks = []
    for page, m in zip(raw, meta, strict=True):
        anns = [dict(href=u, target=u, box=transform(r, m)) for u, r in page["links"]]
        for s, r in page["spans"]:
            b = transform(r, m)
            ann = next((a for a in anns if inside(b, a["box"])), None)
            blocks.append(
                dict(
                    kind="link" if ann else "text",
                    page=m["page"],
                    text=s,
                    **(ann or dict(box=b)),
                )
            )
    return blocks, ["no_table_semantics"]
