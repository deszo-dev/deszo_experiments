"""Row relation projection after the frozen WDA-03 parsers."""

from collections import defaultdict
import re
import sys
from local import OLD, identity

sys.path.append(str(OLD))
from handoff import publish

SIGNS = re.compile(r"\[\d+\]|\*+")
YEAR = re.compile(r"\b(?:19|20)\d\d\b")
UNIT = re.compile(r"шт\.?|ед\.|кг\b|тонн", re.I)


def grid_roles(blocks):
    grids = defaultdict(list)
    for b in blocks:
        if "pos" in b:
            grids[b["pos"][0]].append(b)
    for group in grids.values():
        if "page" not in group[0]:
            continue
        width = max(b["pos"][2] + b["span"][1] - 1 for b in group)
        # TableFinder gives physical cells, including spans. Never copy a
        # header across a page boundary without a continuation identifier.
        for b in group:
            if b["span"][1] == width and SIGNS.match(b["text"].strip()):
                b["kind"] = "footnote"
        top = [b for b in group if b["pos"][1] == 1]
        has_header = any(
            re.search("модель|наименован|обозначен|марка", b["text"], re.I) for b in top
        )
        if has_header:
            depth = max(b["span"][0] for b in top)
            for b in group:
                if b["pos"][1] <= depth:
                    b["kind"] = "header"


def bind(blocks):
    for cell in blocks:
        if cell["kind"] != "cell":
            continue
        t, y, x = cell["pos"]
        grid = [v for v in blocks if v.get("pos", [None])[0] == t]
        headers = [
            v
            for v in grid
            if v["kind"] == "header"
            and v["pos"][1] < y
            and v["pos"][2] < x + cell["span"][1]
            and v["pos"][2] + v["span"][1] > x
            and v["text"]
        ]
        headers.sort(key=lambda v: v["pos"])
        markers = SIGNS.findall(cell["text"])
        notes = []
        for marker in markers:
            selected = [
                v["id"]
                for v in grid
                if v["kind"] == "footnote"
                and (m := SIGNS.match(v["text"].strip()))
                and m[0] == marker
            ]
            if len(selected) == 1:
                notes.extend(selected)
            else:
                cell["note_error"] = (
                    "missing_note" if not selected else "ambiguous_note"
                )
        cell.update(
            headers=[h["id"] for h in headers],
            notes=list(dict.fromkeys(notes)),
            years=[h["id"] for h in headers if YEAR.search(h["text"])],
            units=[h["id"] for h in headers if UNIT.search(h["text"])],
        )


def representation(m, producer, settings, blocks, losses, pages):
    grid_roles(blocks)
    record = publish(m, producer, settings, blocks, losses, pages)
    bind(blocks)
    rep = record["representation"]
    rep["losses"] = sorted(
        set(rep["losses"]) | {c["note_error"] for c in blocks if "note_error" in c}
    )
    rep["status"] = "partial" if rep["losses"] else "complete"
    rep["id"] = identity(record)
    return record
