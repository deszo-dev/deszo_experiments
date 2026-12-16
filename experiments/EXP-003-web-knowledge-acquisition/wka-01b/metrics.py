"""Aggregate only. No identifiers, answers, fragments or private fingerprints."""

from collections import Counter
import csv
from io import StringIO
from prepare import check, dump, sha, excerpt
from review import refs
from attacks import diagnostics, rows_for

FIELDS = "series split kind metric method numerator denominator families lo95 hi95 permutation_p".split()
OUTCOMES = ["supported", "refuted", "insufficient"]
PAIRS = ("AB", "CD", "AC", "BD")
SEMANTICS = "subject role relation scope unit time value modality polarity presence outcome evidence".split()


def check_doc(d):
    doc = d["doc"]
    rep = doc["representation"]
    data = rep["text"].encode()
    check(sha(data) == rep["sha256"] and len(data) == rep["byte_length"], "text drift")
    cursor = 0
    for i, b in enumerate(doc["blocks"]):
        x, y = b["range"]
        check(
            b["id"] == "b" + str(i)
            and cursor == x < y
            and data[y : y + 1] == b"\n"
            and data[x:y].decode().strip(),
            "block drift",
        )
        cursor = y + 1
    check(cursor == len(data), "text tail")
    for j in d["jobs"]:
        check(
            j["outcome"] in OUTCOMES
            and (j["assertion"] is None) == (j["outcome"] == "insufficient"),
            "outcome",
        )
        check(0 in refs(j) and len(refs(j)) >= 2, "no context")
        for p in j["evidence"]:
            x, y = p["range"]
            a, b = p["context"]
            block = doc["blocks"][int(p["block"][1:])]
            check(
                block["range"] == [a, b]
                and a <= x < y <= b
                and data[x:y] == p["quote"].encode()
                and sha(data[x:y]) == p["sha256"],
                "evidence drift",
            )
        if j["assertion"]:
            if d["series"] == "F":
                i = refs(j)[-1]
                cell = doc["blocks"][i]
                check(
                    set(refs(j)) == {0, 1, 2, 2 + cell["column"], i - i % 3 - 1, i}
                    and excerpt(doc, i).replace(",", ".")
                    == (j.get("actual") or j["assertion"]["value"]),
                    "missing dependencies",
                )
            else:
                check(
                    any(
                        j["assertion"]["value"].casefold() in excerpt(doc, i).casefold()
                        for i in refs(j)
                    ),
                    "answer outside references",
                )


def classify(d, j, selected):
    all_refs = set(refs(j))
    a = j["assertion"]
    if not a:
        return all_refs <= selected, None
    if d["series"] == "F":
        needed = {refs(j)[-1]}
    else:
        needed = {
            i
            for i in refs(j)
            if a["value"].casefold() in excerpt(d["doc"], i).casefold()
        }
    return all_refs <= selected, bool(needed & selected)


def aggregate(before, docs, review, schedule, blobs):
    cells = []

    def emit(
        series, split, kind, metric, method, num, den, families, lo="", hi="", p=""
    ):
        cells.append(
            [series, split, kind, metric, method, num, den, families, lo, hi, p]
        )

    jobs = {j["id"]: (d, j) for d in docs for j in d["jobs"]}
    byid = {t: g for g in schedule for t in g["tasks"]}
    check(
        set(jobs) == set(byid) and sum(len(g["tasks"]) for g in schedule) == len(jobs),
        "schedule coverage",
    )
    for series in "FIKL":
        for split in ["dev", "closed"]:
            raw = [
                (d, j)
                for d in before
                for j in d["jobs"]
                if d["split"] == split and j["series"] == series
            ]
            valid = [(d, j) for d, j in raw if j["id"] in jobs]
            family = len({d["family"] for d, j in valid})
            n = len(valid)
            current = [jobs[j["id"]][1] for d, j in valid]

            def total(metric, num, den=n, method="all"):
                emit(series, split, "all", metric, method, num, den, family)

            total("retained", n, len(raw))
            for origin in ("original", "added"):
                prev = [j for d, j in raw if ("old" in j) == (origin == "original")]
                for label in OUTCOMES:
                    total(
                        "origin_" + origin,
                        sum(j["outcome"] == label for j in prev),
                        len(prev),
                        label,
                    )
            total("documents", len({d["id"] for d, j in valid}), n)
            total("evidence_links", sum(len(j["evidence"]) for j in current))
            acts = [dump(j["assertion"]) for j in current if j["kind"] == "direct"]
            total("unique_direct", len(set(acts)), len(acts))
            for kind in sorted({j["kind"] for j in current}):
                ss = [j for j in current if j["kind"] == kind]
                for y in OUTCOMES:
                    ids = [j["id"] for j in ss if j["outcome"] == y]
                    emit(
                        series,
                        split,
                        kind,
                        "class_count",
                        y,
                        len(ids),
                        len(ss),
                        len({jobs[t][0]["family"] for t in ids}),
                    )
                if series == "K":
                    for method, num in sorted(Counter(j["method"] for j in ss).items()):
                        emit(
                            series,
                            split,
                            kind,
                            "proposal",
                            method,
                            num,
                            len(ss),
                            family,
                        )
            total(
                "constant_supported", sum(j["outcome"] == "supported" for j in current)
            )
            checks = [review[j["id"]] for d, j in raw]
            total("blind_exact", sum(not c["errors"] for c in checks), len(checks))
            total(
                "blind_semantic",
                sum(not set(c["errors"]) - {"evidence"} for c in checks),
                len(checks),
            )
            total(
                "blind_outcome",
                sum("outcome" not in c["errors"] for c in checks),
                len(checks),
            )
            for f in SEMANTICS:
                total(
                    "disagreement",
                    sum(f in c["errors"] for c in checks),
                    len(checks),
                    f,
                )
            for first in OUTCOMES:
                vv = [
                    review[j["id"]]["blind"]["outcome"]
                    for d, j in raw
                    if j["outcome"] == first
                ]
                for second in OUTCOMES:
                    total("confusion", vv.count(second), len(vv), first + "/" + second)
            sets = list(
                {byid[j["id"]]["group"]: byid[j["id"]] for j in current}.values()
            )
            for g in sets:
                check(
                    all(jobs[t][1]["series"] == series for t in g["tasks"]), "mixed set"
                )

            def covered(j):
                return classify(jobs[j["id"]][0], j, set(byid[j["id"]]["selected"]))

            flags = [covered(j) for j in current]
            total("all_proofs", sum(a for a, b in flags))
            total(
                "lost_focus",
                sum(b is False for a, b in flags),
                sum(b is not None for a, b in flags),
            )
            total(
                "lost_context_only",
                sum(not a and b is True for a, b in flags),
                sum(b is not None for a, b in flags),
            )
            total(
                "identical",
                sum(g["full_bytes"] == g["kept_bytes"] for g in sets),
                len(sets),
            )
            total("singletons", sum(len(g["tasks"]) == 1 for g in sets), len(sets))
            total(
                "saving20",
                sum(g["kept_bytes"] * 5 <= g["full_bytes"] * 4 for g in sets),
                len(sets),
            )
            for metric, val in (
                ("full_bytes", "full_bytes"),
                ("kept_bytes", "kept_bytes"),
                ("full_blocks", "whole"),
            ):
                total(metric, sum(g[val] for g in sets), len(sets))
            total("kept_blocks", sum(len(g["selected"]) for g in sets), len(sets))
            total(
                "byte_saving",
                sum(g["full_bytes"] - g["kept_bytes"] for g in sets),
                sum(g["full_bytes"] for g in sets),
            )
            for mode in "ABCD":
                ids = [name for g in sets for name in g["calls"][mode]]
                total("dry_calls", len(ids), n, mode)
                total("payload_bytes", sum(len(blobs[k]) for k in ids), len(ids), mode)
            for pair in PAIRS:
                compatible = [g for g in sets if (pair == "AB" or len(g["tasks"]) > 1)]
                useful = [
                    g
                    for g in compatible
                    if (pair in ["AC", "BD"] or g["kept_bytes"] < g["full_bytes"])
                ]
                ids = [t for g in useful for t in g["tasks"]]
                count = len({jobs[t][0]["family"] for t in ids})
                for metric, num, den in [
                    ("pair_tasks", len(ids), n),
                    ("pair_sets", len(useful), len(sets)),
                    (
                        "pair_saving20",
                        sum(
                            g["kept_bytes"] * 5 <= g["full_bytes"] * 4
                            for g in compatible
                        ),
                        len(compatible),
                    ),
                    ("pair_proofs", sum(covered(jobs[t][1])[0] for t in ids), len(ids)),
                    (
                        "pair_unique",
                        len(
                            {
                                dump(jobs[t][1]["assertion"])
                                for t in ids
                                if jobs[t][1]["kind"] == "direct"
                            }
                        ),
                        sum(jobs[t][1]["kind"] == "direct" for t in ids),
                    ),
                ]:
                    emit(series, split, "all", metric, pair, num, den, count)
    diagnostics(rows_for(schedule, blobs, jobs), emit)
    buf = StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(FIELDS)
    writer.writerows(cells)
    return buf.getvalue().encode()
