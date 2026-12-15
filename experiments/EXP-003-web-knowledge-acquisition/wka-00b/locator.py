"""WKA-00B locator. Offsets always index the original UTF-8 text, never a PDF."""
from dataclasses import dataclass
import hashlib
import re

VERSION = "utf8-map/1.0.0"
JOIN = re.compile(r"(?<=\w)-[ \t]*\r?\n[ \t]*(?=\w)")
SPACE = re.compile(r"\s+")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def normal(text):
    """Same characters as WKA-00. Use only on one independent unit."""
    return SPACE.sub(" ", JOIN.sub("", text)).strip()


@dataclass
class View:
    text: str
    spans: list
    edits: list


def index(text, origin=0):
    offsets = [origin]
    for c in text:
        offsets.append(offsets[-1] + len(c.encode()))
    chars, spans, edits = [], [], []
    i = 0
    while i < len(text):
        gap = JOIN.match(text, i)
        if gap:
            j = gap.end()
            left = re.search(r"\w+$", text[:i])[0]
            right = re.match(r"\w+", text[j:])[0]
            token = left + right
            sensitive = (any(c.isdigit() for c in token) or left.isupper() or right.isupper()
                         or any(c.isupper() for c in token[1:]) or min(len(left), len(right)) == 1
                         or right.lower() in {"mm", "kg", "kw", "km", "кг", "мм", "квт", "см"})
            edits.append(("join", offsets[i], offsets[j], sensitive))
        else:
            space = SPACE.match(text, i)
            j = space.end() if space else i + 1
            trim = space and (not chars or j == len(text))
            if trim or (space and text[i:j] != " "):
                edits.append(("trim" if trim else "space", offsets[i], offsets[j], False))
            if not trim:
                chars.append(" " if space else text[i])
                spans.append((offsets[i], offsets[j]))
        i = j
    result = View("".join(chars), spans, edits)
    if result.text != normal(text):
        raise ValueError("normalization divergence")
    return result


def regions(source, data, x, y):
    # Each supplied block is separately searchable. Cells must be separate blocks.
    units = source.get("blocks")
    ranges = [b["bytes"] for b in units] if units is not None else [(x, y)]
    last = 0
    for lo, hi in ranges:
        if not last <= lo < hi <= len(data):
            raise ValueError("invalid or overlapping blocks")
        last = hi
        start, end = max(x, lo), min(y, hi)
        if start >= end:
            continue
        for m in re.finditer(rb"[^\f\x1f]+", data[start:end]):
            yield index(m[0].decode(), start + m.start())


def locator_matches(anchor, row):
    for k in ("section", "point", "role", "unit", "subject", "row", "column"):
        if k in anchor and (type(row.get(k)) is not type(anchor[k]) or row.get(k) != anchor[k]):
            return False, k
    page = anchor.get("page")
    if page is None and "part" in anchor and str(anchor["part"]).isdigit():
        page = int(anchor["part"])
    if page is not None and (type(row.get("page")) is not int or row["page"] != page):
        return False, "page"
    if "page" in anchor and page is None and row.get("page") is not None:
        return False, "page"
    if "printed" in anchor and row.get("printed") != anchor["printed"]:
        return False, "printed"
    return True, None


def one(source, data, anchor, row):
    quote = row.get("quote") or ""
    result = dict(algorithm=VERSION, match="absent", bytes=None, fragment_sha256=None,
                  quote_sha256=sha(quote.encode()) if isinstance(quote, str) and quote else None,
                  reference_hit=False, changes=[], risks=[], locator=False, covers=False)

    def finish(reason):
        return dict(result, reason=reason)

    if not isinstance(quote, str) or not normal(quote):
        return finish("empty")
    try:
        a, b = anchor["bytes"]
        x, y = anchor["context"]
        if not all(type(n) is int for n in (a, b, x, y)) or not 0 <= x <= a < b <= y <= len(data):
            return finish("bounds")
        data[x:y].decode()
        data[a:b].decode()
        if sha(data[a:b]) != anchor["sha256"]:
            return finish("anchor_hash")
        result["locator"], bad = locator_matches(anchor, row)
        q = index(quote)
        found = None
        for v in regions(source, data, x, y):
            at = v.text.find(q.text)
            if at < 0:
                continue
            if found is not None or v.text.find(q.text, at + 1) >= 0:
                result["match"] = "ambiguous"
                return finish("ambiguous")
            start = v.spans[at][0]
            end = v.spans[at + len(q.text) - 1][1]
            found = start, end, v
        if not found:
            result["match"] = "mismatch"
            return finish("not_in_unit")
        start, end, v = found
        if not x <= start < end <= y:
            return finish("mapping")
        raw = data[start:end]
        if normal(raw.decode()) != q.text:
            return finish("roundtrip")
        exact = raw == quote.encode()
        edits = [(kind, i, j, risk) for kind, i, j, risk in v.edits if start <= i < j <= end]
        risks = []
        if not exact:
            if any(op[0] == "join" for op in edits + q.edits):
                risks.append("line_end_hyphen")
            if any(op[3] for op in edits + q.edits) or (risks and anchor.get("sensitive")):
                risks.append("identifier_or_unit")
        result.update(match="exact" if exact else "normalized", bytes=[start, end],
                      fragment_sha256=sha(raw), covers=start <= a and b <= end,
                      changes=[] if exact else [dict(side=side, op=k, bytes=[i, j])
                          for side, ops in (("source", edits), ("quote", q.edits)) for k, i, j, _ in ops],
                      risks=risks)
        if not result["covers"]:
            return finish("outside_anchor")
        if not result["locator"]:
            return finish("wrong_" + bad)
        if row.get("status") != "supported":
            return finish("status")
        if not source.get("url") or row.get("url") != source["url"]:
            return finish("url")
        if "identifier_or_unit" in risks:
            return finish("review_hyphen")
        result["reference_hit"] = True
        return finish("located")
    except (KeyError, ValueError, TypeError, IndexError):
        return finish("invalid_reference_or_utf8")


def compare(source, data, rows):
    """Compatible with the original PDF example. reference_hit is a textual check only."""
    if sha(data) != source.get("text_sha256"):
        return {key: dict(algorithm=VERSION, reason="version", match="unavailable", reference_hit=False,
                          locator=False, covers=False, bytes=None, fragment_sha256=None, quote_sha256=None)
                for key in source["anchors"]}
    return {key: one(source, data, anchor, rows.get(key, {})) for key, anchor in source["anchors"].items()}
