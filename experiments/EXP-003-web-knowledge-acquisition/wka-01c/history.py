"""Reproduce v2's bug and two distinct post-hoc baselines without revising v2."""

import csv
from collections import Counter
from common import V2, LOCAL, REPORTS, get, check, archive
from attacks import rows_for, nearest
from pairs import compare


def audit():
    docs = archive()
    plan = get(V2 / "dispatcher/schedule.json")
    blobs = {p.stem: p.read_bytes() for p in (V2 / "input").glob("*.json")}
    alias = bytes.fromhex(get(V2 / "evaluator/keys.json")["aliases"])
    rows, _, _ = compare(docs, plan, blobs, alias, legacy=True)
    with (REPORTS / "WKA-01B.csv").open(encoding="utf8") as f:
        historical = {
            (r["series"], r["split"], r["method"]): [
                int(r[k]) for k in ("numerator", "denominator")
            ]
            for r in csv.DictReader(f)
            if r["metric"] == "pair_proofs"
        }
    errata = []
    for r in rows:
        if r["pair"] not in ("AC", "BD"):
            continue
        s, part, mode = r["series"], r["part"], r["pair"]
        n, den = historical[s, part, mode]
        bd = next(
            v for v in rows if (v["series"], v["part"], v["pair"]) == (s, part, "BD")
        )
        check(
            n == bd["both"] and den == bd["tasks"] == r["tasks"],
            "v2 error failed to reproduce",
        )
        errata.append(
            dict(
                release="ru-facts-v2",
                series=s,
                part=part,
                metric="pair_proofs",
                pair=mode,
                published=n,
                recomputed=r["both"],
                denominator=den,
                reason="selected_used_for_full" if mode == "AC" else "selected_control",
                verification="sealed_payloads_and_private_map",
            )
        )
    jobs = {j["id"]: (d, j) for d in docs for j in d["jobs"]}
    samples = [r for r in rows_for(plan, blobs, jobs) if r["series"] == "K"]
    tr = [
        (r["features"]["redacted"], r["outcome"])
        for r in samples
        if r["split"] == "dev"
    ]
    results = Counter()
    for r in samples:
        if r["split"] != "closed":
            continue
        flag = "головной организации без дочерних обществ" in r["views"]["question"]
        y = r["outcome"]
        results.update(
            dict(
                n=1,
                phrase=int(flag),
                constant=int(y == "supported"),
                rule=int(y == ("insufficient" if flag else "supported")),
                nearest=int(y == nearest(tr, r["features"]["redacted"])),
            )
        )
    reviews = get(V2 / "evaluator/second-and-disputes.json")
    original = get(LOCAL / "wka-01b/initial.json")
    count = Counter()
    for d in original:
        for j in d["jobs"]:
            v = reviews[j["id"]]
            e = set(v["errors"])
            count["total"] += 1
            count["class_agree"] += int("outcome" not in e)
            count["semantic"] += int(not e - {"evidence"})
            count["complete"] += int(not e)
            count["excluded"] += int(j["id"] not in jobs)
            if (
                j["outcome"] == v["blind"]["outcome"] == "insufficient"
                and not v["blind"]["refs"]
            ):
                count["empty_gap"] += 1
                count["empty_" + j["series"]] += 1
                count["gap_lost_after_selection"] += int(
                    any(
                        j["id"] in g["tasks"]
                        and not {int(p["block"][1:]) for p in j["evidence"]}
                        <= set(g["selected"])
                        for g in plan
                    )
                )
            elif "outcome" in e:
                count["class_error"] += 1
            elif e - {"evidence"}:
                count["other_semantic"] += 1
            elif e:
                count["other_support"] += 1
    return dict(errata=errata, k=dict(results), review=dict(count))


if __name__ == "__main__":
    r = audit()
    for row in r["errata"]:
        print(
            *(
                row[k]
                for k in (
                    "series",
                    "part",
                    "pair",
                    "published",
                    "recomputed",
                    "denominator",
                )
            )
        )
    print(r["k"], r["review"])
