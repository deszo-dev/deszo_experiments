"""Offline verification in a clean checkout, standard library only."""

import csv
import sys
import unittest
from collections import Counter
from common import EXP, HERE, REPORTS, get, check, sha, offline
from feasibility import LABELS, PAIRS
from public import artifacts, checksums, decisions
import test_qualification


def history(a):
    with (REPORTS / "WKA-01B.csv").open(encoding="utf8") as f:
        old = {
            (r["series"], r["split"], r["method"]): (
                int(r["numerator"]),
                int(r["denominator"]),
            )
            for r in csv.DictReader(f)
            if r["metric"] == "pair_proofs"
        }
    rows = a["errata"]
    check(
        len(rows) == len({(r["series"], r["part"], r["pair"]) for r in rows}) == 12,
        "errata rows",
    )
    for r in rows:
        s, part, p = r["series"], r["part"], r["pair"]
        check(
            old[s, part, p] == (r["published"], r["denominator"]), "published numbers"
        )
        check(
            r["published"] == old[s, part, "BD"][0]
            and 0 <= r["recomputed"] <= r["denominator"],
            "prior defect",
        )
        check(p != "BD" or r["published"] == r["recomputed"], "control drift")
    check(a["k"] == dict(n=39, constant=13, nearest=19, phrase=7, rule=20), "K archive")
    r = a["review"]
    check(
        r["total"] == r["class_agree"] + r["class_error"] == 627
        and r["semantic"] + r["other_semantic"] == r["class_agree"]
        and r["empty_gap"]
        == r["empty_I"] + r["empty_K"]
        == r["semantic"] - r["complete"]
        == 86,
        "blind archive",
    )


def aggregates(a):
    m = a["meta"]
    check(
        m["tasks"] == sum(d["n"] for d in a["review"].values()) == m["decisions"],
        "reviews",
    )
    check(
        m["requests"] == sum(d["n"] for d in m["calls"].values())
        and m["request_bytes"] == sum(d["bytes"] for d in m["calls"].values())
        and m["max_bytes"] <= 262144,
        "transport",
    )
    check(
        m["calls"]["A"]["n"] == m["tasks"]
        and m["calls"]["B"]["n"] == m["tasks"] - a["review"]["K/dev"]["n"]
        and m["calls"]["C"]["n"]
        == m["calls"]["D"]["n"]
        == m["sets"] - a["review"]["K/dev"]["n"],
        "K singleton",
    )
    check(
        not m["closed_scored"] and not m["extractor_calls"] and m["access"] == "dev",
        "gate",
    )
    check(m["conflicts"] == sum(a["edge_types"].values()), "conflicts")
    check(
        a["closest"] < 0.75 and sum(r["tasks"] for r in a["sealed"].values()) == 74,
        "sealed queue",
    )
    for r in a["review"].values():
        check(
            0
            <= r["complete"]
            <= r["semantics"]
            <= r["outcome"]
            <= r["n"]
            == sum(r["confusion"].values()),
            "agreement",
        )
    for s in "FIL":
        x = a["selection"]
        check(
            len(
                {
                    (v["blocks"], v["total"], v["sets"], v["full_bytes"])
                    for k, v in x.items()
                    if k.startswith(s + "/")
                }
            )
            == 1,
            "equal budgets",
        )
    rows = decisions(a)
    check(len(rows) == 15, "decision rows")
    for r in rows:
        n = r["tasks"]
        check(r["part"] == "dev" and sum(r[y] for y in LABELS) == n, "classes")
        check(r["status"] == ("PILOT ONLY" if n else "BLOCKED"), "decision")
        check(
            r["left"] == r["both"] + r["lost"]
            and r["right"] == r["both"] + r["gained"]
            and r["right"] + r["context"] + r["boundary"] + r["value"] == n
            and r["alternative"] <= r["right"] <= n
            and r["left"] <= n,
            "proof counts",
        )
        if r["pair"] in ("AC", "BD"):
            check(
                r["left"] == r["right"] == r["both"]
                and r["left_bytes"] == r["right_bytes"]
                and n >= 2 * r["informative"],
                "grouping",
            )
        if r["pair"] in ("AB", "CD"):
            check(
                r["compatible"] == r["informative"] + r["identical"]
                and r["saved20"] <= r["informative"],
                "reduction",
            )
    for s in "FIL":
        check({r["pair"] for r in rows if r["series"] == s} == set(PAIRS), "pair list")
    check({r["gate"] for r in rows if r["series"] == "K"} == set(LABELS), "K classes")
    counts = Counter()
    for r in a["frequency"]:
        counts[r["series"], r["mode"], r["field"]] += sum(r[k] for k in LABELS)
    for (s, m, field), n in counts.items():
        check(
            n == a["review"][s + "/dev"]["n"] and (s != "K" or m == "A"),
            "frequency denominator",
        )
    check(len(a["attacks"]) == 13 * 4 * 3 * 2, "view coverage")
    for r in a["attacks"]:
        n = sum(c[0] for c in r["clusters"])
        hits = sum(c[1] for c in r["clusters"])
        check(
            0 <= hits <= n - r["abstain"] <= n and r["part"] == "dev",
            "diagnostic bounds",
        )
        if r["goal"] == "outcome":
            check(
                sum(r["matrix"].values()) == n
                and sum(r["matrix"].get(k + "/" + k, 0) for k in LABELS) == hits,
                "confusion",
            )
    history(a["v2"])


def verify():
    check(
        (REPORTS / "WKA-01C.sha256").read_bytes() == checksums(),
        "public inventory changed",
    )
    check(
        sha((REPORTS / "WKA-01B.sha256").read_bytes())
        == "964a81817bac0f4055f2b25d2d5d4d39232ada38239b5c1b32362f2721db5639",
        "prior version",
    )
    check(
        (HERE / "schema.json").read_bytes()
        == (EXP / "wka-01b/schema.json").read_bytes(),
        "schema drift",
    )
    a = get(HERE / "aggregate.json")
    aggregates(a)
    for path, bytes_ in artifacts(a).items():
        check(path.read_bytes() == bytes_, "derived file " + path.name)
    print(
        "Public aggregates OK",
        len(a["pairs"]),
        "comparisons,",
        len(a["attacks"]),
        "diagnostics,",
        a["meta"]["requests"],
        "dev requests",
    )


if __name__ == "__main__":
    sys.addaudithook(offline)
    verify()
    run = unittest.TextTestRunner().run(
        unittest.defaultTestLoader.loadTestsFromModule(test_qualification)
    )
    sys.exit(not run.wasSuccessful())
