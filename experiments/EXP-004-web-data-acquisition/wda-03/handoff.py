"""Representation writer. Every position refers to a published byte sequence."""

import re

from common import encode, sha


def normalize(s):
    out = []
    changes = []
    offset = 0
    start = 0
    for m in re.finditer(r"[ \t\xa0]+|[\u2010\u2011]", s):
        literal = s[start : m.start()]
        out.append(literal)
        offset += len(literal.encode())
        old = m.group()
        new = "-" if old[0] in "\u2010\u2011" else " "
        if new != old:
            changes.append([offset, offset + 1, len(old.encode())])
        offset += 1
        out.append(new)
        start = m.end()
    return dict(text="".join(out) + s[start:], patches=changes)


def reverse(n, offset):
    return offset + sum(size - (b - a) for a, b, size in n["patches"] if b <= offset)


def row_links(blocks):
    for cell in blocks:
        if cell["kind"] != "cell":
            continue
        t, r, c = cell["pos"]
        headers = [
            b
            for b in blocks
            if b["kind"] == "header"
            and b["pos"][0] == t
            and b["pos"][1] < r
            and b["pos"][2] <= c < b["pos"][2] + b["span"][1]
        ]
        cell["headers"] = [b["id"] for b in headers if b["text"]]
        cell["units"] = [b["id"] for b in headers if "шт." in b["text"]]
        cell["years"] = [
            b["id"] for b in headers if re.search(r"\b(?:19|20)\d\d\b", b["text"])
        ]
        cell["notes"] = [
            b["id"] for b in blocks if b["kind"] == "footnote" and b["pos"][0] == t
        ]


def publish(m, producer, settings, blocks, losses, pages):
    blob = bytearray()
    section = None
    for i, b in enumerate(blocks, 1):
        t = b["text"].encode()
        bid = f"b{i}"
        if b["kind"] == "heading":
            section = bid
        b.update(
            id=bid,
            range=[len(blob), len(blob) + len(t)],
            section=section,
            prev=f"b{i - 1}" if i > 1 else None,
            next=f"b{i + 1}" if i < len(blocks) else None,
        )
        blob += t + b"\n"
    row_links(blocks)
    if any(b["kind"] == "cell" and not b["headers"] for b in blocks):
        losses.append("missing_header")
    if not blocks:
        losses.append("no_visible_blocks")
    rep = dict(
        producer=producer,
        settings=settings,
        format="text/plain",
        encoding="utf-8",
        text=blob.decode(),
        byte_length=len(blob),
        sha256=sha(blob),
        truncated=False,
        losses=sorted(set(losses)),
        status="partial" if losses else "complete",
        verification="representation_only",
    )
    rep["id"] = sha(
        encode([m["sha256"], producer, settings, rep["sha256"], blocks, pages])
    )
    return dict(
        schema="document-handoff/0.1.0",
        document_id=m["document_id"],
        version_id=m["sha256"],
        source=m["source"],
        original={k: m[k] for k in ("ref", "sha256", "bytes", "kind")},
        representation=rep,
        normalized=normalize(rep["text"]),
        blocks=blocks,
        pages=pages,
    )
