"""Post-seal laboratory scorer. No judgement enters a runtime catalogue."""

import re
from local import check, encode, sha
import metric as legacy


def indexed(blocks):
    return {tuple(b["pos"]): b for b in blocks if "pos" in b}


def expected(g, t, row):
    blocks = indexed(g["blocks"])
    cells = {
        p
        for p, b in blocks.items()
        if p[0] == t and b["kind"] == "cell" and p[1] <= row < p[1] + b["span"][0]
    }
    check(cells, "gold_row")
    refs = {}
    needed = set(cells)
    for p in cells:
        heads = [tuple(b) for a, b in g["relations"] if tuple(a) == p]
        if "notes" in g:
            notes = [tuple(b) for a, b in g["notes"] if tuple(a) == p]
        else:
            # WDA-03 explicitly marks one global note for the single row per table.
            notes = [
                q for q, b in blocks.items() if q[0] == t and b["kind"] == "footnote"
            ]
        units = [
            q
            for q in heads
            if re.search(r"шт\.?|ед\.|кг\b|тонн", blocks[q]["text"], re.I)
        ]
        years = [
            q for q in heads if re.search(r"\b(?:19|20)\d{2}\b", blocks[q]["text"])
        ]
        refs[p] = dict(headers=heads, notes=notes, units=units, years=years)
        needed.update(heads + notes)
    return {q: blocks[q] for q in needed}, refs


def assess(g, t, row, view):
    if view is None:
        return "missing_row"
    want, links = expected(g, t, row)
    actual = indexed(view["blocks"])
    if len(actual) != len(view["blocks"]) or actual.keys() != want.keys():
        return "incomplete_context"
    ids = {b["id"]: key for key, b in actual.items()}
    for p, b in sorted(actual.items()):
        gold = want[p]
        if gold["text"] != b["text"]:
            return "text_" + gold["kind"]
        if not legacy.match(b, gold):
            return "position_or_span"
        for k, refs in links.get(p, {}).items():
            if [ids.get(x) for x in b.get(k, ())] != refs:
                return k + "_relation"
    return "incomplete_output" if view["incomplete"] else None


def edge_counts(blocks, g):
    data = {b["id"]: b for b in blocks}
    actual = [(b, data[h]) for b in blocks for h in b.get("headers", ())]
    gold = indexed(g["blocks"])
    exp = [(gold[tuple(x)], gold[tuple(y)]) for x, y in g["relations"]]

    def anchors(items):
        return [b for b in items if b["kind"] == "link"]

    return (
        legacy.counts(actual, exp, legacy.same_pair),
        legacy.counts(anchors(blocks), anchors(g["blocks"]), legacy.match),
    )


def grade(r, g, views):
    if r:
        check(r["version_id"] == g["version"], "reference_version")
    blocks = r["blocks"] if r else []
    heads, links = edge_counts(blocks, g)
    text = r["representation"]["text"] if r else ""
    target = "".join(b["text"] + "\n" for b in g["blocks"])
    values = []
    for t, row in g["rows"]:
        v = views.get((t, row))
        reason = assess(g, t, row, v)
        values.append(
            dict(
                row=[t, row],
                level=v["level"] if v else None,
                address=v["address"] if v else None,
                oracle_verified=reason is None,
                reason=reason,
            )
        )
    expected_rows = {tuple(x) for x in g["rows"]}
    exact = sum(x["oracle_verified"] for x in values)
    verified = sum(x["level"] == "source_verified" for x in values)
    false = sum(
        x["level"] == "source_verified" and not x["oracle_verified"] for x in values
    )
    false += sum(
        v["level"] == "source_verified"
        for k, v in views.items()
        if k not in expected_rows
    )
    quote = g["abstain"]["quote"]
    return dict(
        rows=values,
        ok=exact,
        n=len(values),
        versions=int(exact == len(values)),
        source=verified,
        false_source=false,
        candidates=sum(k in views for k in expected_rows),
        extra=len(views.keys() - expected_rows),
        h_tp=heads[0],
        h_fp=heads[1],
        h_fn=heads[2],
        l_tp=links[0],
        l_fp=links[1],
        l_fn=links[2],
        chars=len(target),
        edits=legacy.distance(text, target),
        ambiguous=sum(b["text"] == quote for b in blocks) > 1,
        fingerprint=sha(encode([r, values])),
    )


def group(values):
    fields = "ok n versions candidates source false_source extra h_tp h_fp h_fn l_tp l_fp l_fn chars edits".split()
    d = {k: sum(v[k] for v in values) for k in fields}
    d.update(
        h_f1=legacy.f1(d, "h"),
        l_f1=legacy.f1(d, "l"),
        cer=d["edits"] / d["chars"],
        layouts=len(values),
        ambiguous=sum(v["ambiguous"] for v in values),
    )
    return d
