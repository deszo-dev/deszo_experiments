"""Offline scorer, exact multisets for edges, explicit geometric matching for anchors."""

from collections import Counter
from common import check, encode, sha
from handoff import normalize
from reader import context, locate


def distance(a, b):
    if a == b:
        return 0
    if len(a) > len(b):
        a, b = b, a
    if not a:
        return len(b)
    prev = list(range(len(a) + 1))
    for j, y in enumerate(b, 1):
        row = [j]
        for i, x in enumerate(a, 1):
            row.append(min(prev[i] + 1, row[-1] + 1, prev[i - 1] + int(x != y)))
        prev = row
    return prev[-1]


def iou(a, b):
    def area(v):
        return max(0, v[2] - v[0]) * max(0, v[3] - v[1])

    intersection = area(
        [max(a[0], b[0]), max(a[1], b[1]), min(a[2], b[2]), min(a[3], b[3])]
    )
    return intersection / (area(a) + area(b) - intersection)


def match(a, b):
    if not all(
        a.get(k) == b.get(k)
        for k in ("text", "kind", "pos", "span", "path", "page", "href", "target")
    ):
        return False
    return "box" not in a or iou(a["box"], b["box"]) >= 0.8


def edges(blocks):
    d = {b["id"]: b for b in blocks}
    return [(b, d[h]) for b in blocks for h in b.get("headers", [])]


def counts(actual, expected, eq):
    pool = list(expected)
    for a in actual:
        for i, b in enumerate(pool):
            if eq(a, b):
                pool.pop(i)
                break
    tp = len(expected) - len(pool)
    return [tp, len(actual) - tp, len(pool)]


def relations(g):
    b = {tuple(b["pos"]): b for b in g["blocks"] if "pos" in b}
    return [(b[tuple(c)], b[tuple(h)]) for c, h in g["relations"]]


def same_pair(x, y):
    return match(x[0], y[0]) and match(x[1], y[1])


def links(blocks):
    return [b for b in blocks if b["kind"] == "link"]


def acceptance(r, g, t, row):
    expected = [b for b in g["blocks"] if b.get("pos", [None])[0] == t]
    try:
        actual = context(r, t, row)
    except ValueError as exc:
        return str(exc)
    if len(actual) != len(expected):
        return "incomplete_context"
    for a, b in zip(actual, expected):
        if not match(a, b):
            if a["text"] != b["text"]:
                return "text_" + b["kind"]
            if a.get("path") != b.get("path"):
                return "path"
            return "position_or_span"
    exp = [pair for pair in relations(g) if pair[0]["pos"][:2] == [t, row]]
    if counts(edges(actual), exp, same_pair)[1:] != [0, 0]:
        return "header_relation"
    if not any(b.get("units") and b.get("years") and b.get("notes") for b in actual):
        return "unit_year_note"
    return None


def score(r, g):
    blocks = r["blocks"] if r else []
    if r:
        check(r["version_id"] == g["version"], "gold_version")
    ref = "".join(b["text"] + "\n" for b in g["blocks"])
    s = r["representation"]["text"] if r else ""
    norm = normalize(ref)["text"]
    test = r["normalized"]["text"] if r else ""
    heads = counts(edges(blocks), relations(g), same_pair)
    urls = counts(links(blocks), links(g["blocks"]), match)
    reasons = Counter()
    accepted = []
    candidates = 0
    for t, row in g["rows"]:
        if r and any(b["kind"] == "cell" and b["pos"][:2] == [t, row] for b in blocks):
            candidates += 1
        reason = acceptance(r, g, t, row) if r else "failed"
        if reason:
            reasons[reason] += 1
        else:
            accepted.append([t, row])
    abstain = "no_result"
    if r:
        try:
            locate(r, g["abstain"]["quote"])
            abstain = "one_extracted"
        except ValueError as exc:
            abstain = str(exc)
    return dict(
        ok=len(accepted),
        n=len(g["rows"]),
        candidates=candidates,
        accepted=accepted,
        miss=reasons,
        versions=int(accepted == g["rows"]),
        h_tp=heads[0],
        h_fp=heads[1],
        h_fn=heads[2],
        l_tp=urls[0],
        l_fp=urls[1],
        l_fn=urls[2],
        edits=distance(s, ref),
        chars=len(ref),
        norm_edits=distance(test, norm),
        norm_chars=len(norm),
        ambiguity=abstain,
        fingerprint=sha(
            encode([blocks, s, accepted, r["pages"], r["representation"]["id"]])
        )
        if r
        else None,
    )


def f1(d, prefix):
    t, f, n = [d[prefix + "_" + k] for k in ("tp", "fp", "fn")]
    return 2 * t / (2 * t + f + n) if t + f + n else None


SUM = "ok n candidates versions h_tp h_fp h_fn l_tp l_fp l_fn edits chars norm_edits norm_chars wall_us cpu_us io_read io_write raw_bytes record_bytes input_bytes".split()


def aggregate(rows):
    d = {k: sum(r[k] for r in rows) for k in SUM}
    check(len({r["version"] for r in rows}) == len(rows), "duplicate")
    d.update(
        peak=max(r["job_peak"] for r in rows),
        temp=max(r["temp_peak"] for r in rows),
        errors=sum(bool(r["error"]) for r in rows),
        missing=d["n"] - d["candidates"],
        rejected=d["candidates"] - d["ok"],
        h_f1=f1(d, "h"),
        l_f1=f1(d, "l"),
        cer=d["edits"] / d["chars"],
        norm_cer=d["norm_edits"] / d["norm_chars"],
        ambiguous=sum(r["ambiguity"] == "ambiguous" for r in rows),
        reopened=d["ok"],
    )
    return d


def passed(d, engine):
    return (
        d["ok"] >= 0.9 * d["n"]
        and all(d[k] is None or d[k] >= 0.95 for k in ("h_f1", "l_f1"))
        and d["cer"] <= (0.05 if engine in ("all", "select") else 0.01)
    )
