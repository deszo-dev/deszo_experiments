"""Native selectors are constrained to the local original, never any URL."""

import contextlib
import sys
from io import BytesIO

from common import require
from packet import PROFILES, source

XPATH = "//table//tr/th | //table//tr/td"
CRAWL_SCHEMA = {
    "name": "printed-cells-v1",
    "baseSelector": XPATH,
    "fields": [{"name": "cell", "type": "text"}],
}


def path(node):
    # lxml.getpath omits [1] when the tag is unique. Use the handoff convention.
    parts = []
    while node is not None:
        n = 1 + sum(s.tag == node.tag for s in node.itersiblings(preceding=True))
        parts.append(f"{node.tag}[{n}]")
        node = node.getparent()
    return "/" + "/".join(reversed(parts))


def crawl(html):
    with contextlib.redirect_stdout(sys.stderr):
        from crawl4ai.extraction_strategy import JsonXPathExtractionStrategy

        class Located(JsonXPathExtractionStrategy):
            def _get_element_text(self, element):
                return dict(text=super()._get_element_text(element), path=path(element))

        cells = Located(CRAWL_SCHEMA).extract("about:blank", html)
    return [row["cell"] for row in cells]


def parsel(html):
    from parsel import Selector

    root = Selector(text=html, type="html")
    return [
        dict(text=node.xpath("string(.)").get().strip(), path=path(node.root))
        for node in root.xpath(XPATH)
    ]


def geometry(data, pages):
    import pdfplumber

    cells = []
    with pdfplumber.open(BytesIO(data)) as doc:
        for page, meta in zip(doc.pages, pages, strict=True):
            if meta["ocr"]:
                continue
            for tab in page.dedupe_chars().find_tables():
                for row, values in zip(tab.rows, tab.extract(), strict=True):
                    for box, value in zip(row.cells, values, strict=True):
                        if box is not None:
                            cells.append(
                                dict(page=page.page_number, box=list(box), text=value)
                            )
    return cells


def location(b):
    return b["path"] if "path" in b else (b["page"], *b["box"])


def project(packet, profile):
    rec = packet["record"]
    require(profile in PROFILES[rec["original"]["kind"]], "unsupported_profile")
    if profile == "E00":
        return None
    data = source(packet)
    if profile == "E03":
        return geometry(data, rec["pages"])
    enc = rec["representation"]["settings"].get("charset", "utf-8")
    require(enc in ("utf-8", "cp1251"), "charset")
    html = data.decode(enc, "strict").removeprefix("\ufeff")
    return (crawl if profile == "E01" else parsel)(html)


def bindings(native, rec):
    """Only an exact locator and quote, including blank cells, may refer back."""
    if native is None:
        return None
    text = {}
    for b in native:
        k = location(b)
        require(k not in text, "ambiguous_locator")
        text[k] = b["text"]
    bound = set()
    for b in rec["blocks"]:
        if b["kind"] not in ("cell", "header", "footnote"):
            continue
        if text.get(location(b)) == b["text"]:
            bound.add(b["id"])
    return bound
