"""Proof coverage by address in the actual projection, with a private block map."""

from collections import Counter
from itertools import combinations
from common import check, dump, CUT
from dispatch import display, conflicts
from reader import validate
from review import refs
from feasibility import PAIRS, LABELS


def primary_focus(j):
    # A trailing qualification is not necessarily the answer. Prefer the exact
    # shared anchor when adjudication identified it in an independent proof.
    primary = refs(j)
    for path in j.get("alternatives", []):
        if path["focus"] in primary:
            return path["focus"]
    return primary[-1]


def classify(j, ix, whole):
    # Each path has its own focus and dependencies. A number elsewhere never counts.
    if j.get("absence"):
        return "ok" if ix == whole else "boundary"
    primary = set(refs(j))
    paths = [(primary, primary_focus(j))]
    paths.extend((set(a["refs"]), a["focus"]) for a in j.get("alternatives", []))
    for k, (path, focus) in enumerate(paths):
        check(0 in path and focus in path and path <= whole, "unvalidated proof path")
        if path <= ix:
            return "alternative" if k else "ok"
    if j["outcome"] == "insufficient":
        return "boundary"
    return "context" if any(focus in ix for _, focus in paths) else "value"


def inspect(d, g, blobs, key):
    blocks = display(d, key)
    mapping = {b["id"]: i for i, b in enumerate(blocks)}
    tasks = {j["id"]: j for j in d["jobs"]}
    ids = g["tasks"]
    check(
        ids and len(ids) == len(set(ids)) and set(ids) <= tasks.keys(),
        "duplicate or unknown tasks",
    )
    check(
        len(mapping) == len(blocks) == g["whole"] and d["id"] == g["version"],
        "wrong version",
    )
    jobs = [tasks[t] for t in ids]
    check(
        len({j["series"] for j in jobs}) == 1
        and not any(conflicts(a, b) for a, b in combinations(jobs, 2)),
        "incompatible",
    )
    whole = set(range(len(blocks)))
    check(
        sorted(set(g["selected"])) == g["selected"] and set(g["selected"]) <= whole,
        "bad selection",
    )
    expected = [dict(id=j["id"], requirement=j["requirement"]) for j in jobs]
    totals = {}
    status = {j["id"]: {} for j in jobs}
    packets = {}
    for mode, names in g["calls"].items():
        wanted = [[t] for t in expected] if mode in "AB" else [expected]
        check(mode in "ABCD" and len(names) == len(wanted), "call cardinality")
        packets[mode] = []
        for name, q in zip(names, wanted, strict=True):
            packet = validate(blobs[name])
            check(
                packet["tasks"] == q
                and packet["as_of"] == CUT
                and packet["version"] == d["id"]
                and packet["subject"] == d["subject"],
                "version or question drift",
            )
            ix = []
            for b in packet["blocks"]:
                i = mapping.get(b["id"])
                check(i is not None and blocks[i] == b, "foreign or edited block")
                ix.append(i)
            check(
                ix == (list(range(len(blocks))) if mode in "AC" else g["selected"]),
                "unequal material",
            )
            totals[mode] = sum(1 + len(b["text"].encode()) for b in packet["blocks"])
            for t in q:
                status[t["id"]][mode] = classify(tasks[t["id"]], set(ix), whole)
            packets[mode].append(packet)
    check(set(totals) == ({"A"} if g.get("single") else set("ABCD")), "missing mode")
    check(
        totals["A"] == g["full_bytes"]
        and totals.get("B", totals["A"]) == g["kept_bytes"],
        "byte counts",
    )
    return status, packets


def sufficient(state):
    return state in ("ok", "alternative")


def fact(j):
    # Gaps are distinct requirements. Do not coalesce missing assertions as null.
    return dump(j["assertion"]) if j["kind"] == "direct" else j["id"]


def compare(docs, plan, blobs, aliases, legacy=False):
    bydoc = {d["id"]: d for d in docs}
    jobs = {j["id"]: (d, j) for d in docs for j in d["jobs"]}
    names = [key for g in plan for seq in g["calls"].values() for key in seq]
    check(
        len(names) == len(set(names)) == len(blobs) and set(names) == blobs.keys(),
        "packet inventory",
    )
    check(
        Counter(j for g in plan for j in g["tasks"]) == Counter(jobs.keys()), "coverage"
    )
    states = {}
    packets = {}
    for g in plan:
        if not legacy:
            check(
                bool(g.get("single")) == (jobs[g["tasks"][0]][1]["series"] == "K"),
                "K mode",
            )
        status, loaded = inspect(bydoc[g["version"]], g, blobs, aliases)
        check(g["group"] not in packets, "duplicate group")
        states.update(status)
        packets[g["group"]] = loaded
    out = []
    details = []
    for s in "FILK":
        for part in ("dev", "closed"):
            groups = [
                g
                for g in plan
                if jobs[g["tasks"][0]][1]["series"] == s
                and bydoc[g["version"]]["split"] == part
            ]
            for pair in (("A",) if s == "K" else PAIRS):
                seen = set()
                fit = []
                unique_direct = set()
                eligible = []
                for g in groups:
                    ids = []
                    here = set()
                    for t in g["tasks"]:
                        j = jobs[t][1]
                        k = fact(j)
                        if not legacy and (k in seen or k in here):
                            continue
                        if pair not in ("AB", "A") and len(g["tasks"]) < 2:
                            continue
                        ids.append(t)
                        here.add(k)
                    if not ids or pair not in ("AB", "A") and len(ids) < 2:
                        continue
                    fit.append(g)
                    seen.update(here)
                    if pair in ("AB", "CD") and g["full_bytes"] == g["kept_bytes"]:
                        continue
                    for t in ids:
                        if jobs[t][1]["kind"] == "direct":
                            unique_direct.add(fact(jobs[t][1]))
                        eligible.append((g, t))
                left, right = pair[0], pair[-1]
                c = Counter()
                useful = {g["group"]: g for g, t in eligible}
                for g, t in eligible:
                    a, b = states[t][left], states[t][right]
                    x, y = sufficient(a), sufficient(b)
                    c.update(
                        dict(
                            left=int(x),
                            right=int(y),
                            both=int(x and y),
                            lost=int(x and not y),
                            gained=int(y and not x),
                        )
                    )
                    c[b] += 1
                    if not (x and y):
                        details.append(
                            dict(
                                task=t, pair=pair, version=g["version"], left=a, right=b
                            )
                        )

                def families(items):
                    return len({jobs[t][0]["family"] for _, t in items})

                row = dict(
                    series=s,
                    part=part,
                    pair=pair,
                    documents=len({g["version"] for g in useful.values()}),
                    families=families(eligible),
                    tasks=len(eligible),
                    unique_direct=len(unique_direct),
                    compatible=len(fit),
                    informative=len(useful),
                    identical=sum(g["full_bytes"] == g["kept_bytes"] for g in fit),
                    saved20=(
                        sum(g["kept_bytes"] * 5 <= g["full_bytes"] * 4 for g in fit)
                        if pair in ("AB", "CD")
                        else None
                    ),
                    left_bytes=sum(
                        g["full_bytes" if left in "AC" else "kept_bytes"] for g in fit
                    ),
                    right_bytes=sum(
                        g["full_bytes" if right in "AC" else "kept_bytes"] for g in fit
                    ),
                )
                for k in (
                    "left",
                    "right",
                    "both",
                    "lost",
                    "gained",
                    "value",
                    "context",
                    "boundary",
                    "alternative",
                ):
                    row[k] = c[k]
                for label in LABELS:
                    subset = [
                        (g, t) for g, t in eligible if jobs[t][1]["outcome"] == label
                    ]
                    row[label] = len(subset)
                    row[label + "_families"] = families(subset)
                out.append(row)
    return out, details, packets
