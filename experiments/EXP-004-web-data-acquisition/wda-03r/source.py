"""Narrow independent checker for complete explicit UTF-8 HTML tables.

This is an additional parser of the original, not a comparison of two
projections of the same DOM. Reject unsupported syntax and ambiguous notes.
"""

import re
from collections import Counter
from html.parser import HTMLParser
from local import check, encode, sha


class Proof(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack = [("", "", Counter())]
        self.entries = []
        self.coverage = set()
        self.cell = None
        self.t = 0
        self.row = 0
        self.active = False

    def handle_starttag(self, tag, attrs):
        parent, path, count = self.stack[-1]
        count[tag] += 1
        path += f"/{tag}[{count[tag]}]"
        a = dict(attrs)
        check(len(a) == len(attrs), "duplicate_attribute")
        check(
            tag not in {"style", "template", "noscript"}
            and not set(a).intersection({"hidden", "style"}),
            "visibility",
        )
        if tag == "table":
            check(not self.active, "nested_table")
            self.t += 1
            self.row = 0
            self.active = True
        if tag == "tr":
            check(self.active, "outside_table")
            self.row += 1
        if tag in ("td", "th"):
            check(self.cell is None and parent == "tr", "ambiguous_cell")
            j = 1
            while (self.t, self.row, j) in self.coverage:
                j += 1
            rs, cs = [int(a.get(n, 1)) for n in ("rowspan", "colspan")]
            check(0 < rs <= 1000 and 0 < cs <= 1000, "span")
            for i in range(self.row, self.row + rs):
                for k in range(j, j + cs):
                    check((self.t, i, k) not in self.coverage, "overlap")
                    self.coverage.add((self.t, i, k))
            self.cell = dict(
                path=path,
                pos=[self.t, self.row, j],
                span=[rs, cs],
                text="",
                kind="footnote"
                if "/tfoot[" in path
                else "header"
                if tag == "th"
                else "cell",
            )
            self.entries.append(self.cell)
        elif self.cell is not None:
            check(
                tag in ("b", "em", "i", "span", "strong", "sup", "sub"),
                "unsupported_inline",
            )
        if tag not in (
            "meta",
            "link",
            "img",
            "br",
            "hr",
            "base",
            "col",
            "input",
            "source",
            "wbr",
        ):
            self.stack.append((tag, path, Counter()))

    def handle_endtag(self, tag):
        check(len(self.stack) > 1 and self.stack.pop()[0] == tag, "implicit_path")
        if tag in ("td", "th"):
            self.cell = None
        if tag == "table":
            self.active = False

    def handle_data(self, text):
        if self.cell is not None:
            self.cell["text"] += text


def independently(data, blocks):
    p = Proof()
    p.feed(data.decode("utf-8-sig", "strict"))
    p.close()
    check(len(p.stack) == 1 and p.entries, "unsupported_html")
    observed = {b["path"]: b for b in blocks if "pos" in b}
    check(len(observed) == len(p.entries), "cell_count")
    used_notes = set()
    for cell in p.entries:
        b = observed.get(cell["path"], {})
        check(all(b.get(k) == v for k, v in cell.items()), "source_cell")
        if cell["kind"] != "cell":
            continue
        table, row, x = cell["pos"]
        cols = set(range(x, x + cell["span"][1]))
        heads = []
        notes = []
        tags = re.findall(r"\*+|\[[0-9]+\]", cell["text"])
        for ref in p.entries:
            t, y, j = ref["pos"]
            if t != table:
                continue
            ident = observed[ref["path"]]["id"]
            if (
                ref["kind"] == "header"
                and y < row
                and cols.intersection(range(j, j + ref["span"][1]))
            ):
                check(ref["text"], "blank_header")
                heads.append(ident)
            if ref["kind"] == "footnote":
                lead = re.match(r"\s*(\*+|\[[0-9]+\])", ref["text"])
                check(lead, "uncertain_note")
                if lead.group(1) in tags:
                    notes.append(ident)
        check(
            len(notes) == len(set(tags)) and set(b["notes"]) == set(notes),
            "note_relation",
        )
        used_notes.update(notes)
        check(heads and b["headers"] == heads, "header_relation")
        if not tags:
            check(not notes, "spurious_note")
    check(
        used_notes == {b["id"] for b in blocks if b["kind"] == "footnote"},
        "unattached_note",
    )
    return sha(encode(p.entries))


def receipt(record, data):
    value = dict(hash=True, method=None, match=False)
    if record["original"]["kind"] in ("html", "dom"):
        value.update(method="html.parser/1")
        try:
            value.update(receipt=independently(data, record["blocks"]), match=True)
        except (
            UnicodeError,
            ValueError,
            KeyError,
            IndexError,
            TypeError,
            AssertionError,
        ) as exc:
            value.update(reason=str(exc)[:64])
    else:
        value.update(reason="no_independent_pdf_text")
    return value
