"""Recompute the six public CSVs without access to the private preparation area."""

from collections import Counter
import sys
import unittest

import metrics as m
from private import BASE, HERE, STEM, check, digest, read, s, verify

SUMS = BASE / (STEM + ".sha256")
COUNTS = BASE / (STEM + "-counts.json")


def group_checks(g):
    n = g["n"]
    check(
        g["repeated"] == bool(g["reasons"])
        and g["extra_calls"] == int(g["repeated"]) * n,
        "repeat scope",
    )
    for mode, count in zip(m.MODES, (n, 1, 1 + g["extra_calls"]), strict=True):
        cost = g["costs"][mode]
        check(
            cost["calls"] == cost["completed"] == count
            and cost["attempts"] >= count
            and cost["cached"] <= cost["input"]
            and cost["input"] + cost["output"] == cost["tokens"],
            "invalid resource ledger",
        )
    check(g["costs"]["H"]["tokens"] >= g["costs"]["C"]["tokens"], "lost C cost")
    for v in m.VIEWS:
        summary = g["views"][v]
        for mode in m.MODES:
            r = summary["sides"][mode]
            check(
                n == r["n"] == sum(r["confusion"].values())
                and 0 <= r["confirmed"] <= r["direct"] <= n
                and r["confirmed"] <= r["correct"]
                and 0 <= r["correct"] <= r["semantic"] <= n
                and r["correct"] <= min(r["reading"], r["evidence"], r["identity"])
                and max(r["reading"], r["evidence"], r["identity"]) <= n
                and r["fully_wrong"] == int(not r["correct"])
                and r["shared"]
                == max(r["errors"].values(), default=0)
                <= n - r["correct"],
                "invalid requirement counts",
            )
        if not g["repeated"]:
            check(summary["sides"]["H"] == summary["sides"]["C"], "H reuse")
        for x, y in m.PAIRS:
            delta = summary["transitions"][x + y]
            before, after = [summary["sides"][mode]["correct"] for mode in (x, y)]
            check(
                delta["won"] - delta["lost"] == after - before
                and 0 <= delta["lost"] <= before
                and 0 <= delta["won"] <= n - before
                and 0 <= delta["new_false"] <= n,
                "unpaired difference",
            )


def check_facts(data):
    for split in ("plan", "diagnostic", "remainder"):
        groups, facts = m.select(data, split, "FI")
        check(len(facts) == len(data["facts"][split]), "unknown family")
        for family, views in facts.items():
            selected = [g for g in groups if g["family"] == family]
            for v in m.VIEWS:
                for kind in ("semantic", "proved"):
                    records = views[v][kind]
                    sides = records["sides"]
                    check(
                        len({r["tp"] + r["fn"] for r in sides.values()}) == 1,
                        "inconsistent number of reference facts",
                    )
                    for mode in m.MODES:
                        r = sides[mode]
                        direct = sum(
                            g["views"][v]["sides"][mode]["direct"] for g in selected
                        )
                        check(
                            min(r.values()) >= 0
                            and r["tp"] + r["fn"] <= r["direct"] == direct,
                            "unique facts",
                        )
                    for x, y in m.PAIRS:
                        t = records["changes"][x + y]
                        check(
                            min(t.values()) >= 0
                            and t["common"] + t["lost"] == sides[x]["tp"]
                            and t["common"] + t["won"] == sides[y]["tp"],
                            "intersection counts",
                        )


def reconcile(data):
    check(data["schema"] == "wka-r-counts/1", "unsupported ledger")
    plan = verify.public_plan()
    totals = Counter()
    for i, (expected, g) in enumerate(zip(plan, data["groups"], strict=True), 1):
        check(
            i == g["rank"] and all(g[k] == v for k, v in expected.items()),
            "public plan mismatch",
        )
        group_checks(g)
        totals.update(g["costs"]["A"])
        totals.update(g["costs"]["H"])
    log = data["technical"]
    check(
        all(log[k] == v for k, v in totals.items() if k != "route_ns")
        and log["calls"] == log["sessions"] == log["completed"] == log["echoes"] == 359
        and log["attempts"] == 363
        and log["tokens"] == 2541506
        and log["entries"] == 564
        and log["reviewed"] == 192
        and log["citations"] == {"exact": 2798}
        and log["statuses"] == {"ok": 359, "transport": 2, "budget": 2}
        and log["first_quota"] == 73
        and log["second_quota"] < 90,
        "technical reconciliation",
    )
    check_facts(data)
    for series, correct, tp, fp, fn in (
        ("F", 186, 126, 0, 0),
        ("I", 73, 54, 1, 2),
        ("FI", 259, 180, 1, 2),
    ):
        groups, facts = m.select(data, "plan", series)
        for mode in m.MODES:
            v = m.side(groups, facts, "strict", mode)
            check(
                (v["correct"], v["proved_tp"], v["proved_fp"], v["proved_fn"])
                == (correct, tp, fp, fn),
                "published strict result",
            )
        for p in m.PAIRS:
            check(
                all(
                    not sum(g["views"]["strict"]["transitions"][p].values())
                    for g in groups
                )
                and all(
                    not f["strict"]["proved"]["changes"][p]["lost"]
                    for f in facts.values()
                ),
                "unexpected paired loss",
            )


def inventory(tables):
    paths = [
        BASE / "WKA-01-PILOT-R.sha256",
        BASE / "WKA-01-PILOT-R-plan.md",
        BASE / "WKA-01-PILOT-R-continuation.md",
        COUNTS,
        BASE / (STEM + ".md"),
        *[BASE / (STEM + suffix) for suffix in tables],
    ]
    for folder in (HERE, HERE.parent / "continuation"):
        paths.extend(
            p
            for p in folder.iterdir()
            if p.is_file() and p.suffix in (".md", ".py", ".sha256")
        )
    check(
        all(p.is_file() and p == p.resolve() for p in paths),
        "missing or redirected artifact",
    )
    return "".join(
        digest(p) + "  " + p.relative_to(s.ROOT).as_posix() + "\n"
        for p in sorted(paths, key=lambda f: f.as_posix())
    ).encode()


def main():
    sys.addaudithook(verify.offline)
    check(sys.argv[1:] in ([], ["--seal"]), "usage")
    verify.verify_files()
    verify.verify_launch()
    data = read(COUNTS)
    reconcile(data)
    tables = m.render(data)
    for suffix, raw in tables.items():
        check((BASE / (STEM + suffix)).read_bytes() == raw, "public replay " + suffix)
    tests = unittest.defaultTestLoader.discover(str(HERE), pattern="test_results.py")
    result = unittest.TextTestRunner().run(tests)
    check(result.wasSuccessful() and result.testsRun >= 12, "result tests")
    sums = inventory(tables)
    if sys.argv[1:] and not SUMS.exists():
        s.save(SUMS, sums)
    check(SUMS.read_bytes() == sums, "result checksums")
    print("Public replay OK. 56 groups, 17 families, 359 calls, 6 tables.")


if __name__ == "__main__":
    main()
