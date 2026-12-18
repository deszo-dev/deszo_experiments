"""Independently reopen the exact stored bundles on both passes, without a parser."""

from common import ROOT, load, check, sha, encode
from reader import validate, context, name


def audit_rows(ops, metrics, manifest, gold):
    receipts = []
    requested = {
        (r["run"], r["series"], r["engine"], r["id"]): r["accepted"] for r in metrics
    }
    for op in ops:
        if op["phase"] != "warm":
            continue
        key = op["id"]
        rows = requested.get((op["run"], op["series"], op["engine"], key), [])
        if not rows:
            continue
        log, obj = load(ROOT / op["file"])[op["index"]]
        check(
            all(log[x] == op[x] for x in ("id", "run", "series", "engine", "phase")),
            "reopen_job",
        )
        r = obj["record"]
        validate(manifest[key], r)
        doc = gold[key]
        check(r["version_id"] == doc["version"], "reopen_version")
        pub = r["representation"]["text"].encode()
        for t, y in rows:
            ctx = context(r, t, y)
            expected = {
                tuple(b["pos"]): b
                for b in doc["blocks"]
                if "pos" in b and b["pos"][0] == t
            }
            check(len(ctx) == len(expected) and [t, y] in doc["rows"], "reopen_count")
            byid = {b["id"]: b for b in ctx}
            verified = []
            for b in ctx:
                ref = expected.pop(tuple(b["pos"]))
                a, z = b["range"]
                check(
                    pub[a:z].decode() == ref["text"]
                    and ref["kind"] == b["kind"]
                    and ref["span"] == b["span"],
                    "reopen_quote",
                )
                if "path" in ref:
                    check(ref["path"] == b["path"], "reopen_path")
                else:
                    check(ref["page"] == b["page"], "reopen_page")
                    l, u, w, v = ref["box"]
                    x0, y0, x1, y1 = b["box"]
                    intersection = max(0, min(w, x1) - max(l, x0)) * max(
                        0, min(v, y1) - max(u, y0)
                    )
                    union = (w - l) * (v - u) + (x1 - x0) * (y1 - y0) - intersection
                    check(5 * intersection >= 4 * union, "reopen_IoU")
                if b["kind"] == "cell":
                    headers = [byid[h]["pos"] for h in b["headers"]]
                    check(
                        headers == [h for c, h in doc["relations"] if c == b["pos"]],
                        "reopen_headers",
                    )
                    check(
                        [byid[h]["pos"] for h in b["notes"]]
                        == [
                            v["pos"]
                            for v in doc["blocks"]
                            if v["kind"] == "footnote" and v["pos"][0] == t
                        ],
                        "reopen_note",
                    )
                verified.append(b["range"])
            check(not expected, "reopen_context")
            receipts.append(
                dict(
                    id=key,
                    engine=op["engine"],
                    run=op["run"],
                    series=op["series"],
                    file=op["file"],
                    index=op["index"],
                    address=name(r) + f"#row-{t}-{y}",
                    ranges=verified,
                    context_sha256=sha(encode(ctx)),
                )
            )
    return receipts
