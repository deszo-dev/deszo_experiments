"""Deterministic D2, first slice. Query order and labels never enter storage."""

import random
from collections import Counter

from fixtures.generate import (
    P,
    PLAN,
    Corpus,
    encode,
    sha,
    registry,
    company,
    request,
    quantity,
    FRESH,
    OLD,
)

DEPTHS = (1, 3, 5, 10, 16)
SEED = PLAN["seed"]


def chunks(size, branched=False, roots=5):
    """Emit complete proof chains per chunk and a final query manifest."""
    if size < 5000 or size % 500:
        raise ValueError("D2 requires balanced groups of 20 companies")
    count = size // 25
    if roots < 5 or roots % 5 or roots > count:
        raise ValueError("invalid D2 product root count")
    rng = random.Random(SEED)
    base, delta = Corpus(), Corpus()
    registry(base)
    # Keep the P1 vocabulary. Only this corpus's frozen hierarchy is active.
    base.rows["relations"].clear()
    for i in range(151, count + 1):
        base.put("entities", company(i), kind="company", title=f"Завод {i}")
        # Keep the original encoding through 1M. Larger directories are
        # registered before any facts, with K1 still unsealed.
        if count > 40000 and i % 20000 == 0:
            yield 1, False, base.rows
            base = Corpus()
    for i in range(1, max(DEPTHS)):
        base.edge(
            f"d2-step-{i}", f"class:level{i}", f"class:level{i + 1}", "subclass_of"
        )

    def product(i):
        depth = DEPTHS[i % len(DEPTHS)]
        suffix = f"-{i//5}" if i >= 5 else ""
        return f"software:d{depth}{suffix}", f"d2-leaf-{depth}{suffix}"

    for i in range(roots):
        depth = DEPTHS[i % len(DEPTHS)]
        obj, leaf = product(i)
        base.put("entities", obj, kind="product", title=obj)
        base.edge(leaf, obj, f"class:level{17 - depth}")
    if branched:
        # Add equal-length alternatives, a high-degree side hub, and multiple parents.
        # Existing d2-* edge IDs precede z-* for deterministic tie-breaking.
        for i in (2, 6, 10, 13):
            alt = f"class:term{i}"
            base.edge(f"z-a{i}", f"class:level{i}", alt, "subclass_of")
            base.edge(f"z-b{i}", alt, f"class:level{i+2}", "subclass_of")
        for i in range(20, 60):
            base.edge(f"z-hub-{i}", "class:level8", f"class:term{i}", "subclass_of")
            base.edge(f"z-merge-{i}", f"class:term{i}", "class:root", "subclass_of")
    # A 20-company block has 500 assertions. Heavy subjects also have suppliers.
    weights = [10] * 10 + [25] * 6 + [50] * 3 + [100]
    labels = ["MISSING"] * 2 + ["STALE"] * 2 + ["CONFLICT"] + ["SATISFIED"] * 15
    companies = list(range(1, count + 1))
    rng.shuffle(companies)
    gold, queries = {}, []
    target = "class:level16"
    for j, n in enumerate(companies):
        if j % 20 == 0:
            rng.shuffle(weights)
            rng.shuffle(labels)
        total = weights[j % 20]
        label = labels[j % 20]
        depth = DEPTHS[j % len(DEPTHS)]
        root, leaf = product(j % roots)
        obj = root if label != "MISSING" else "software:x"
        # Append 100 new assertions and their proof chains, including real hits.
        dest = delta if j < 100 else base
        copies = (1, 3, 10)[j % 3]
        for obs in range(copies):
            dest.fact(
                n,
                obj,
                label=f"main-{n}-{obs}",
                date=OLD if label == "STALE" else FRESH,
                origin=f"wire:{n}" if obs < 2 else "auto",
                text=f"Завод {n}. {obj}. Свидетельство {obs}.",
            )
        if label == "CONFLICT":
            base.fact(n, target, neg=True, label=f"deny-{n}")
        occupied = 1 + (label == "CONFLICT")
        for i in range(total - occupied):
            name = f"other-{n}-{i}"
            if i < 2:
                to = (
                    n % count + 1
                    if i == 0
                    else next(
                        k
                        for k in range(1, 8)
                        if k not in (n, n % count + 1) and k >= n % 5 + 1
                    )
                )
                base.fact(
                    n,
                    company(to),
                    "supplies",
                    scope="sales",
                    label=name,
                    text=f"{n} supplies {to}",
                )
            else:
                base.fact(
                    n,
                    quantity("kW", 100 + i),
                    "measures",
                    scope="sales",
                    label=name,
                    text=f"{n}. {100 + i} kW.",
                )
        if branched and j % 10 == 0:
            base.cert(n, [obj])
            base.attempt(request(n, target, snapshot=2))
            base.rows["attempts"][-1]["id"] = f"attempt:d2:{n}"
            base.put(
                "events",
                f"event:d2:{n}",
                assertion=base.rows["assertions"][-1]["id"],
                kind="retracted",
                effective=None,
                at=1,
                access=P["access_scope"],
            )
        q = request(n, target, snapshot=2)
        q["id"] = sha(encode(q))
        gold[q["id"]] = dict(
            status=label,
            depth=depth if label != "MISSING" else 0,
            subject=company(n),
            observations=copies,
            facts=total,
            inserted=dest is delta,
        )
        if roots != 5:
            gold[q["id"]].update(root=root, leaf=leaf)
        queries.append(q)
        if (j + 1) % 100 == 0 or j + 1 == count:
            yield 1, j + 1 == count, base.rows
            base = Corpus()
    for table in ("observations", "assertions"):
        for row in delta.rows[table]:
            row.update(at=2, recorded_at=P["snapshots"]["K2"])
    rng.shuffle(queries)
    # Keep the plan example representative of a hit with a non-empty path.
    first = next(
        i
        for i, q in enumerate(queries)
        if gold[q["id"]]["status"] == "SATISFIED" and gold[q["id"]]["depth"] == 5
    )
    queries[0], queries[first] = queries[first], queries[0]
    policy = {k: v for k, v in P.items() if k != "time_vectors"}
    yield 2, True, delta.rows
    yield 0, True, (dict(policy=policy, queries=queries), gold)


def dataset(size):
    # Preserve the original two-line encoding for historical KG-05A reports.
    base, delta = Corpus(), Corpus()
    count = size // 25
    for stage, _, rows in chunks(size):
        if not stage:
            data, gold = rows
            break
        for name, values in rows.items():
            (base if stage == 1 else delta).rows[name].extend(values)
    policy, queries = data["policy"], data["queries"]
    stages = [dict(tables=d.rows, policy=policy, queries=[]) for d in (base, delta)]
    records = {}
    for table in base.rows:
        rows = sorted(base.rows[table] + delta.rows[table], key=lambda r: r["id"])
        if len(rows) != len({r["id"] for r in rows}):
            raise ValueError("overlap in " + table)
        records[table] = dict(count=len(rows), sha256=sha(encode(rows)))
    if records["assertions"]["count"] != size or len(delta.rows["assertions"]) != 100:
        raise ValueError("cardinality")
    payload = b"".join(encode(stage) + b"\n" for stage in stages)
    meta = dict(
        seed=SEED,
        assertions=size,
        companies=count,
        records=records,
        append=100,
        input_bytes=len(payload),
        input_sha256=sha(payload),
        gold_sha256=sha(encode(gold)),
        distributions={
            k: dict(sorted(Counter(str(g[k]) for g in gold.values()).items()))
            for k in ("status", "observations", "facts", "depth")
        },
    )
    return payload, dict(policy=policy, queries=queries), gold, meta


def requests(data, widths, profile, deadline_ms):
    n = len(data["queries"])
    if (
        len(set(widths)) != len(widths)
        or not widths
        or any(not 1 <= w <= n for w in widths)
        or profile not in ("smoke", "screen", "confirm")
    ):
        raise ValueError("invalid widths/profile")
    steps = []

    def add(tag, width, trial, start):
        steps.append(dict(kind=tag, width=width, trial=trial, start=start % n))

    add("restart", 1, 0, 0)
    for w in widths:
        if profile == "smoke":
            add("sample", w, 1, 0)
            continue
        # Independent of the selected subset of widths. Corresponding runs are paired.
        for trial in range(1, 4):
            rng = random.Random(SEED * 1_000_000 + w * 10 + trial)
            warm, measured = (30, 100) if profile == "confirm" else (int(trial == 1), 1)
            for i in range(warm + measured):
                add("warmup" if i < warm else "sample", w, trial, rng.randrange(n))
    if profile == "screen":
        # Coverage pass, kept separate from performance samples.
        for start in range(0, n, 100):
            add("coverage", min(n - start, 100), 0, start)
    return dict(
        **data, profile=profile, widths=widths, schedule=steps, deadline_ms=deadline_ms
    )
