"""Independent post-seal C audit. Reads stored files and source labels, no reader or parser."""

from collections import defaultdict
import re
import sys
import time
from local import (
    Path,
    check,
    digest,
    encode,
    identity,
    jsonl,
    lines,
    load,
    name,
    resolve,
    save,
    sha,
)


def audit(g, record, view):
    t, y = map(int, view["address"].split("#row-", 1)[1].split("-"))
    check(name(record) + f"#row-{t}-{y}" == view["address"], "reopen_address")
    check(
        [t, y] in g["rows"] and g["version"] == record["version_id"], "reopen_version"
    )
    needed = {}
    ids = {b["id"]: b for b in record["blocks"]}
    text = record["representation"]["text"].encode()
    check(sha(text) == record["representation"]["sha256"], "reopen_text")
    # Start from each independently annotated cell, following its explicit edges.
    cells = []
    for b in g["blocks"]:
        if b["kind"] == "cell":
            a, r, _ = b["pos"]
            if a == t and y in range(r, r + b["span"][0]):
                cells.append(b["pos"])
    heads = defaultdict(list)
    notes = defaultdict(list)
    for relation, targets in (("relations", heads), ("notes", notes)):
        for source, dest in g[relation]:
            if source in cells:
                targets[tuple(source)].append(dest)
    for b in g["blocks"]:
        p = b.get("pos")
        if p and (
            p in cells or any(p in refs for refs in [*heads.values(), *notes.values()])
        ):
            needed[tuple(p)] = b
    check(len(view["blocks"]) == len(needed), "reopen_count")
    selected = {b["id"]: b["pos"] for b in view["blocks"]}
    for b in view["blocks"]:
        check(ids[b["id"]] == b, "reopen_block")
        pos = tuple(b["pos"])
        check(pos in needed, "reopen_position")
        target = needed.pop(pos)
        start, end = b["range"]
        check(
            text[start:end].decode() == target["text"] == b["text"]
            and b["kind"] == target["kind"]
            and b["span"] == target["span"],
            "reopen_quote",
        )
        if "path" in target:
            check(b["path"] == target["path"], "reopen_path")
        else:
            check(b["page"] == target["page"], "reopen_page")
            a, bx, c, d = b["box"]
            e, f, h, i = target["box"]
            intersect = max(0, min(c, h) - max(a, e)) * max(0, min(d, i) - max(bx, f))
            check(
                9 * intersect >= 4 * ((c - a) * (d - bx) + (h - e) * (i - f)),
                "reopen_area",
            )
        if b["kind"] == "cell":
            check([selected[x] for x in b["headers"]] == heads[pos], "reopen_headers")
            check([selected[x] for x in b["notes"]] == notes[pos], "reopen_notes")
            labels = [v for v in g["blocks"] if v.get("pos") in heads[pos]]
            for key, pattern in (
                ("units", r"шт\.?|ед\.|кг\b|тонн"),
                ("years", r"\b(?:19|20)\d\d\b"),
            ):
                check(
                    [selected[x] for x in b[key]]
                    == [
                        v["pos"] for v in labels if re.search(pattern, v["text"], re.I)
                    ],
                    "reopen_" + key,
                )
    check(not needed, "reopen_missing")
    return dict(
        address=view["address"],
        ranges=[b["range"] for b in view["blocks"]],
        sha256=sha(encode(view)),
    )


def run(rows):
    labels = load("closed/gold.json")
    for n in (1, 2):
        base = Path("results") / f"C{n}"
        hits = {v["address"]: v for v in lines(base / "candidates.jsonl")}
        registry = load(base / "catalog.json")
        for summary in rows:
            if summary["run"] != n:
                continue
            for row in summary["rows"]:
                if not row["oracle_verified"]:
                    continue
                v = hits[row["address"]]
                path = v["address"].split("#")[0]
                meta = registry[path]
                record_path = resolve(base, meta["record"])
                check(digest(record_path) == meta["sha256"], "reopen_record")
                r = load(record_path)
                check(identity(r) == r["representation"]["id"], "reopen_identity")
                check(
                    digest(resolve(base, r["original"]["ref"])) == r["version_id"],
                    "reopen_original",
                )
                yield dict(
                    run=n,
                    id=meta["id"],
                    engine=meta["engine"],
                    **audit(labels[meta["id"]], r, v),
                )


if __name__ == "__main__":
    start = time.perf_counter_ns()
    cpu = time.process_time_ns()
    buf = jsonl(run(lines("judgements/C.jsonl")))
    path = Path("judgements/reopen.jsonl")
    if "--write" in sys.argv:
        path.write_bytes(buf)
        save(
            "checks/reopen-cost.json",
            dict(
                wall_us=(time.perf_counter_ns() - start) // 1000,
                cpu_us=(time.process_time_ns() - cpu) // 1000,
                output_bytes=len(buf),
            ),
        )
    else:
        check(path.read_bytes() == buf, "reopen replay")
    print(len(buf.splitlines()), "independently reopened")
