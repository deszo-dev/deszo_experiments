"""D2 inputs, independent proof witnesses and deterministic parallel schedules."""

import hashlib
import random
from collections import Counter, defaultdict
from contextlib import nullcontext
from fixtures import scaling
from fixtures.generate import P, encode, sha
from harness.check import require
from harness.knowledge_oracle import index_chunk


def prepare(size, branched, source=None, selected=None, roots=5):
    policy = {k: v for k, v in P.items() if k != "time_vectors"}
    counts = Counter()
    parts = []
    digest = hashlib.sha256()
    supplies = defaultdict(list)
    witnesses = {}
    small = defaultdict(list)
    with source.open("wb") if source else nullcontext() as output:
        for k, last, rows in scaling.chunks(size, branched, roots):
            if not k:
                data, gold = rows
                break
            line = encode([k, last, dict(policy=policy, tables=rows, queries=[])])
            require(len(line) <= 32 * 1024**2, "stream chunk too large")
            if output:
                output.write(line + b"\n")
            digest.update(line + b"\n")
            parts.append(
                dict(
                    k=k,
                    last=last,
                    bytes=len(line),
                    sha256=sha(line),
                    assertions=len(rows["assertions"]),
                )
            )
            counts.update({t: len(a) for t, a in rows.items()})
            if size <= 10000:
                for name, items in rows.items():
                    small[name].extend(items)
            index_chunk(rows, witnesses, selected)
            if branched:
                for a in rows["assertions"]:
                    b = a["body"]
                    if b["predicate_id"] == "supplies":
                        supplies[b["subject_id"]].append((a["id"], b["object"]["id"]))
    require(
        counts["assertions"] == size
        and parts[-1]["assertions"] == 100
        and len(gold) == size // 25,
        "cardinality",
    )
    paths = sorted(
        [
            [x, a, y, b, z]
            for i in range(1, 11)
            for x in [f"company:C{i}"]
            for a, y in supplies[x]
            for b, z in supplies[y]
            if x != z
        ]
    )
    records = {
        name: dict(
            count=len(items), sha256=sha(encode(sorted(items, key=lambda r: r["id"])))
        )
        for name, items in small.items()
    }
    meta = dict(
        assertions=size,
        companies=size // 25,
        branched=branched,
        counts=dict(counts),
        parts=parts,
        max_chunk_bytes=max(p["bytes"] for p in parts),
        input_bytes=sum(p["bytes"] + 1 for p in parts),
        input_sha256=digest.hexdigest(),
        gold_sha256=sha(encode(gold)),
        request_sha256=sha(encode(data)),
        records=records,
        suppliers=paths,
    )
    return data, gold, meta, witnesses


def requests(data, branched, widths, concurrency=1, trial=0):
    n = len(data["queries"])
    require(concurrency in (1, 4, 8) and trial in (0, 1, 2, 3), "profile")
    require(
        widths
        and len(set(widths)) == len(widths)
        and all(0 < w * concurrency <= n for w in widths),
        "width",
    )
    require(
        (not trial and concurrency == 1) or len(widths) == 1,
        "one point per confirm process",
    )
    steps = []

    def add(kind, w, t, start):
        steps.append(dict(kind=kind, width=w * concurrency, trial=t, start=start % n))

    add("restart", widths[0], trial, 0)
    if trial:
        w = widths[0]
        order = list(range(n))
        random.Random(scaling.SEED + w * 10000 + trial).shuffle(order)
        for j in range(130):
            add("warmup" if j < 30 else "sample", w, trial, order[j])
    else:
        starts = {w: random.Random(scaling.SEED + w * 17).randrange(n) for w in widths}
        for w in widths:
            add("warmup", w, 0, starts[w] - w)
        for t in (1, 2, 3):
            order = list(widths)
            random.Random(scaling.SEED + t).shuffle(order)
            for w in order:
                add("sample", w, t, starts[w] + (t - 1) * w)
        if n <= 4000:
            for i in range(0, n, 100):
                add("coverage", min(n - i, 100), 0, i)
    return dict(
        **data,
        profile="confirm" if trial else "screen",
        branched=branched,
        concurrency=concurrency,
        widths=[w * concurrency for w in widths],
        schedule=steps,
        deadline_ms=120000,
    )
