"""Dev review rules v1. No file access, extraction, adjudication or P1 writes."""

from collections import Counter, defaultdict
from hashlib import sha256
from decimal import Decimal
from re import escape, fullmatch, findall, search
from unicodedata import normalize


def text(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("non-empty text required")
    return " ".join(normalize("NFC", value).split())


def value_key(value):
    raw = text(value)
    if fullmatch(r"[+-]?\d+(?:[.,]\d+)?", raw):
        return Decimal(raw.replace(",", "."))
    return raw.casefold()


def anchored(value, source):
    if isinstance(value_key(value), Decimal):
        return bool(search(r"(?<![\w+-])(?<!\d[.,])" + escape(value) + r"(?!\w|[.,]\d)", source))
    return value in source


def code(value):
    if not isinstance(value, str) or not fullmatch(r"[a-z][a-z0-9_.-]*", value):
        raise ValueError("expected a canonical code")
    return value


def require(condition, message):
    if not condition:
        raise ValueError(message)


def indices(items, n):
    require(isinstance(items, list) and all(type(i) is int and 0 <= i < n for i in items),
            "invalid block index")
    require(len(set(items)) == len(items), "duplicate block")
    return sorted(items)


def context(doc):
    rep = doc["representation"]
    data = rep["text"].encode()
    require(sha256(data).hexdigest() == rep["sha256"] and len(data) == rep["byte_length"],
            "representation drift")
    blocks = doc["blocks"]
    require(bool(blocks), "empty representation")
    lines, offset = [], 0
    for i, block in enumerate(blocks):
        a, b = block["range"]
        require(block["id"] == f"b{i}" and offset == a < b and data[b:b+1] == b"\n",
                "invalid block map")
        lines.append(data[a:b].decode())
        offset = b + 1
    require(offset == len(data), "unmapped bytes")
    return lines


def valid_scan(row):
    scan = row.get("search")
    n = row.get("block_count")
    if not isinstance(scan, dict) or type(n) is not int or n < 1:
        return False
    try:
        checked = indices(scan.get("checked"), n)
        refs = indices(row["refs"], n)
        code(scan.get("method"))
        code(row["missing"])
        code(row["reason"])
    except ValueError:
        return False
    if row["reason"] == "absent":
        return not refs and scan.get("scope") == "whole" and checked == list(range(n))
    return bool(refs) and scan.get("scope") == "limited" and set(refs) <= set(checked)


def annotation(d, data):
    """Validate an explicit private annotation against its own dev representation."""
    require(d["split"] == "dev" and not d.get("diagnostic"), "dev only")
    doc = d["doc"]
    require(data["version"] == doc["version_id"]
            and data["representation"] == doc["representation"]["sha256"], "stale source")
    lines = context(doc)
    n = len(lines)
    fmt = data["outcome"]
    require(fmt in ("supported", "refuted", "insufficient"), "outcome")
    req = text(data["requirement"])
    refs = indices(data["refs"], n)
    row = dict(
        version=doc["version_id"], representation=doc["representation"]["sha256"],
        subject=text(d["subject"]), requirement=req, outcome=fmt, refs=refs,
        block_count=n,
        role=code(data["role"]), relation=code(data["relation"]), scope=code(data["scope"]),
        time=data.get("time"), modality=code(data["modality"]), unit=data.get("unit"),
        value=None, proposed=None, reason=None, missing=None, search=None,
    )
    for key in ("time", "unit"):
        if row[key] is not None:
            row[key] = text(row[key])
    gap = fmt == "insufficient"
    if gap:
        require(data.get("value") is None and data.get("proposed") is None, "gap with value")
        row["reason"] = code(data["reason"])
        row["missing"] = code(data["missing"])
        scan = data["search"]
        checked = indices(scan["checked"], n)
        row["search"] = dict(scope=scan["scope"], checked=checked, method=code(scan["method"]))
        require(valid_scan(row), "invalid search scope or coverage")
    else:
        require(all(data.get(k) is None for k in ("missing", "reason", "search")), "spurious gap")
        require(0 in refs and len(refs) >= 2, "heading and evidence required")
        value = data["value"]
        text(value)
        require(any(anchored(value, lines[i]) for i in refs if i != 0), "unanchored answer")
        row["value"] = value
        if fmt == "refuted":
            proposed = text(data["proposed"])
            require(value_key(proposed) != value_key(value) and anchored(proposed, req),
                    "distinct proposal must be in question")
            row["proposed"] = proposed
        else:
            require(data.get("proposed") is None, "unexpected proposal")
    return row


def balanced_forms(rows):
    """Return blockers for classification, never drop rows to improve the result."""
    groups = defaultdict(Counter)
    for row in rows:
        words = findall(r"[а-яёa-z]+", text(row["requirement"]).casefold())
        require(bool(words), "missing question form")
        require(row["outcome"] in ("supported", "refuted", "insufficient"), "outcome")
        groups[words[0]][row["outcome"]] += 1
    return {
        word: dict(counts) for word, counts in groups.items()
        if sum(counts.values()) >= 2 and len(counts) == 1
    }


def classification_gate(rows):
    rows = list(rows)
    missing = sorted({"supported", "refuted", "insufficient"} - {r["outcome"] for r in rows})
    hints = balanced_forms(rows)
    return dict(missing=missing, hints=hints,
                status="BLOCKED" if missing or hints else "REVIEW_REQUIRED")


def route(answer, lines, *, dated_event=False):
    """Flag repair targets with no gold. No change of value or grant of trust."""
    reasons = []
    identity = answer.get("identifier")
    if answer.get("identity") == "explicit":
        valid = False
        if isinstance(identity, dict):
            i, raw = identity.get("block"), identity.get("value")
            mention = answer.get("mention")
            kind = identity.get("kind")
            pattern = {"inn": r"[0-9]{10}", "ogrn": r"[0-9]{13}"}.get(kind)
            valid = bool(
                pattern and isinstance(raw, str) and fullmatch(pattern, raw)
                and type(i) is int and 0 <= i < len(lines)
                and isinstance(mention, str) and mention.strip() and mention in lines[i]
                and raw in findall(r"\b[0-9]+\b", lines[i])
            )
        if not valid:
            reasons.append("identity_evidence")
    if dated_event and not (answer.get("time") or "").strip():
        reasons.append("event_time")
    if answer.get("relation") == "measured_effect":
        proof = answer.get("effect_evidence")
        if not isinstance(proof, dict):
            proof = {}
        i, quote = proof.get("block"), proof.get("quote")
        if not (
            answer.get("modality") == "actual" and type(i) is int and 0 <= i < len(lines)
            and isinstance(quote, str) and quote.strip() and quote in lines[i]
        ):
            reasons.append("effect")
    return reasons
