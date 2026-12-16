"""Static HTML adapters. The native DOM and its serialization precede projection."""

import codecs
import re
from collections import Counter
from urllib.parse import urljoin


def decode(data):
    declared = {
        codecs.lookup(e.decode("ascii")).name
        for e in re.findall(
            rb'<meta\b[^>]*?charset\s*=\s*["\x27]?([-\w]+)', data[:2048], re.IGNORECASE
        )
    }
    if data.startswith(codecs.BOM_UTF8):
        declared.add("utf-8")
    if len(declared) > 1:
        raise ValueError("encoding_conflict")
    enc = next(iter(declared), "utf-8")
    if enc not in ("utf-8", "cp1251"):
        raise ValueError("unsupported_charset")
    text = data.decode(enc, "strict").removeprefix("\ufeff")
    if enc == "cp1251" and not data.isascii():
        try:
            data.decode("utf-8", "strict")
        except UnicodeError:
            pass
        else:
            raise ValueError("encoding_conflict")
    return text, dict(charset=enc, reason="meta/BOM" if declared else "strict_utf8")


def lxml_dom(s):
    from lxml import etree, html

    def tree(el):
        kids = [el.text] if el.text else []
        for c in el:
            if isinstance(c.tag, str):
                kids.append(tree(c))
            if c.tail:
                kids.append(c.tail)
        return [el.tag, dict(el.attrib), kids]

    root = html.document_fromstring(s, parser=html.HTMLParser(no_network=True))
    return dict(
        html=etree.tostring(root, method="html", encoding="unicode"), tree=tree(root)
    )


def hidden(t, a):
    return (
        t in {"script", "style", "template", "noscript"}
        or "hidden" in a
        or bool(
            re.search(
                r"(display\s*:\s*none|visibility\s*:\s*hidden)",
                a.get("style", ""),
                re.IGNORECASE,
            )
        )
    )


def flat(obj):
    if isinstance(obj, str):
        return obj
    t, a, children = obj
    return "" if hidden(t, a) else "".join(map(flat, children))


def project(dom, url):
    blocks = []
    links = []
    tables = []
    used = {}
    base = None
    row = 0

    def visit(n, path):
        nonlocal base, row
        t, a, kids = n
        if hidden(t, a):
            return
        if t == "base" and base is None and "href" in a:
            base = urljoin(url, a["href"])
        if t == "table":
            tables.append(path)
            row = 0
        if t == "tr":
            row += 1
        if t in ("td", "th"):
            tab = len(tables)
            col = 1
            while (tab, row, col) in used:
                col += 1
            rs, cs = (int(a.get(k, "1")) for k in ("rowspan", "colspan"))
            if not 1 <= rs <= 1000 or not 1 <= cs <= 1000:
                raise ValueError("span")
            for y in range(row, row + rs):
                for x in range(col, col + cs):
                    used[tab, y, x] = True
            kind = (
                "header" if t == "th" else "footnote" if "/tfoot[" in path else "cell"
            )
            blocks.append(
                dict(
                    kind=kind,
                    pos=[tab, row, col],
                    span=[rs, cs],
                    path=path,
                    text=flat(n),
                )
            )
            return
        if t == "a" and "href" in a:
            b = dict(kind="link", path=path, text=flat(n), href=a["href"])
            blocks.append(b)
            links.append(b)
            return
        if t in ["h1", "h2", "h3", "h4", "h5", "h6", "li", "p"] and not any(
            isinstance(k, list) and k[0] == "a" for k in kids
        ):
            blocks.append(
                dict(
                    kind="list" if t == "li" else "text" if t == "p" else "heading",
                    text=flat(n),
                    path=path,
                )
            )
            return
        counts = Counter()
        for child in kids:
            if isinstance(child, str):
                counts["text()"] += 1
                if t in ("body", "section", "div", "article", "p") and child.strip():
                    blocks.append(
                        dict(
                            kind="text",
                            path=path + f"/text()[{counts['text()']}]",
                            text=child,
                        )
                    )
            else:
                tag = child[0]
                counts[tag] += 1
                visit(child, path + f"/{tag}[{counts[tag]}]")

    visit(dom, "/html[1]")
    for b in links:
        b["target"] = urljoin(base or url, b["href"])
    return blocks, dict(base=base or url, tables=tables)
