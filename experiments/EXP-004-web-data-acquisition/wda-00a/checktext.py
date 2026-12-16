"""Two separate checks. Only the second accepts an independent reference."""

import re

from lab import CASES, REF, answer, clean, fp, js, sha


def normal(s):
    return re.sub(r"\s+", " ", re.sub(r"(?<=\w)-[ \t]*\r?\n[ \t]*(?=\w)", "", s)).strip()


def locate(text, claim):
    """Return UTF-8 offsets of the unique match, including normalized whitespace."""
    if not claim.strip():
        return dict(match="no_answer")
    if not text:
        return dict(match="unavailable")
    pattern = r"\s+".join(re.escape(w) for w in normal(claim).split())
    # Deleted line-end hyphens remain inside the final byte interval.
    marks = list(re.finditer(r"(?<=\w)-[ \t]*\r?\n[ \t]*(?=\w)", text))
    keep = list(range(len(text)))
    for m in reversed(marks):
        del keep[m.start() : m.end()]
    plain = "".join(text[i] for i in keep)
    hits = list(re.finditer(pattern, plain))
    if len(hits) != 1:
        return dict(match="ambiguous" if hits else "mismatch")
    a = keep[hits[0].start()]
    b = keep[hits[0].end() - 1] + 1
    raw = text[a:b]
    assert normal(raw) == normal(claim)
    return dict(
        match="exact" if raw == claim else "normalized",
        sha256=sha(raw),
        range=[len(text[:a].encode()), len(text[:b].encode())],
    )


def window(text, found, context):
    if not context or "range" not in found:
        return False
    left, right = found["range"]
    data = text.encode()
    before = data[:left].decode().split()[-2:]
    after = data[right:].decode().split()[:2]
    claimed = normal(context)
    expected = normal(" ".join(before + [data[left:right].decode()] + after))
    return claimed == expected and len(claimed) > len(normal(data[left:right].decode()))


def tool_check(r):
    """No oracle or network. Text only from the requested operation, never its input."""
    target = CASES[r["case_id"]]["url"]
    a, _ = answer(r["answer"])
    hits = []
    for key, op in r["calls"].items():
        if not op["done"] or op.get("error"):
            continue
        bodies = [x.get("text", "") for x in op["results"] if x.get("url") == target and not x.get("error")]
        if op.get("target") == target and op.get("text"):
            bodies.append(op["text"])
        for text in bodies:
            if not text or re.fullmatch(r"(Total lines|Number of pages): \d+", text):
                continue
            loc = locate(text, a["quote"])
            hits.append(dict(action=key, hit=loc, window=window(text, loc, a["context"]), payload=fp(text)))
    match = [x for x in hits if "range" in x["hit"]]
    # A snippet or prose response without block coordinates cannot bind a page/list.
    return dict(
        kind="check_tool",
        matches=hits,
        quote=len(match) == 1,
        locator=False,
        context=len(match) == 1 and match[0]["window"],
        handoff=False,
        reason="no_bound_blocks_or_version" if hits else "no_source_text",
    )


def independent_check(case, a, record, directory):
    result = dict(kind="check_copy", quote=False, context=False, locator=False, hit=None)
    if not record or not record.get("view"):
        return dict(result, reason="download_or_view_unavailable")
    if case == "C3":
        return dict(result, reason="render_unverified")
    doc = "H" if case == "C1" else "P"
    ref = js(REF / "sources.json")[doc]
    anchor = ref["anchors"][doc + "1"]
    meta = record["view"]
    data = (directory / (record["sha256"] + ".txt")).read_bytes()
    if meta["sha256"] != sha(data) or meta["bytes"] != len(data):
        raise ValueError("view mismatch")
    if ref["text_sha256"] != sha(data):
        return dict(result, reason="different_representation")
    lo, hi = anchor["context"]
    block = data[lo:hi].decode()
    x, y = anchor["bytes"]
    if sha(data[x:y]) != anchor["sha256"]:
        raise ValueError("anchor mismatch")
    loc = locate(block, a["quote"])
    matches = "range" in loc and normal(data[x:y].decode()) in normal(a["quote"])
    located = a["locator"] == anchor["part"] and ref["url"] in [clean(u) for u in a["urls"]]
    result.update(
        hit=loc,
        block=anchor["part"],
        expected=anchor["bytes"],
        quote=matches,
        locator=located and matches,
        context=bool(matches and window(block, loc, a["context"])),
        version_match=ref["sha256"] == record["sha256"],
        source_sha256=record["sha256"],
        representation_sha256=sha(data),
        anchor_in_quote=bool(matches),
    )
    if "range" in loc:
        loc["range"] = [v + lo for v in loc["range"]]
    return result
