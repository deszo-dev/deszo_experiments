"""Create private drafts for visual inspection, independent of future extraction."""

import argparse
import asyncio
import io
import re
from collections import defaultdict

import pdfplumber

from financial import BASE, pdf, raw, norm
from records import put


def rows(data, n):
    with pdf.PdfDocument(data) as d:
        page = d[n - 1]
        text = page.get_textpage().get_text_bounded()
        width, height = page.get_size()
    groups = defaultdict(list)
    if len(text.strip()) > 80:
        with pdfplumber.open(io.BytesIO(data)) as d:
            for word in d.pages[n - 1].extract_words(x_tolerance=2, y_tolerance=3):
                groups[int(word["top"])].append((round(word["x0"]), word["text"]))
        method = "pdfplumber"
    else:
        from ocr import read

        for y, s in asyncio.run(read(data, n)):
            groups[y].append((0, s))
        method = "windows-ocr"
    out = []
    for y, line in sorted(groups.items()):
        txt = " ".join(s for _, s in sorted(line))
        if not re.match(r"(итог[оo]|всего|итог)\b", txt, re.I):
            continue
        # The OCR engine returns separate text columns. Keep a review strip.
        nums = []
        for t, words in groups.items():
            if abs(t - y) <= 5:
                nums.extend((x, s) for x, s in words if re.search(r"\d", s))
        out.append(
            dict(
                top=y,
                title=re.split(r"\d", txt)[0].strip()[:65],
                raw=" ".join(s for x, s in sorted(nums, key=lambda p: p[0])),
            )
        )
    return dict(
        method=method,
        size=[round(width), round(height)],
        rows=out,
        position="финансовомположении" in norm(text),
        page=n,
    )


def draft(key, n):
    path = BASE / "draft" / (key + ".json")
    if not path.exists():
        draft = rows(raw("data/raw/" + key.replace("_", "/") + ".pdf"), n)
        put(path, draft)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "pages", help="Private file of pairs: upstream key and physical page"
    )
    for line in open(ap.parse_args().pages, encoding="utf8"):
        k, number = line.split()
        draft(k, int(number))
