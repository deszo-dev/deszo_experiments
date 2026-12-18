"""Verify published tables and synthetic regressions without a vault or third-party packages."""

import sys
import unittest

from guard import HERE, EXP, SOURCE, LABELS, check, read, sha, offline
from blind import frozen
from replay import AGG, tables, REPORTS
import test_contract

CHECKSUMS = REPORTS / "WKA-01D.sha256"


def checksums():
    files = [p for p in HERE.iterdir() if p.is_file()]
    files.extend(p for p in REPORTS.glob("WKA-01D*") if p != CHECKSUMS and p.is_file())
    return "".join(
        f"{sha(p.read_bytes())}  {p.relative_to(EXP).as_posix()}\n"
        for p in sorted(files)
    ).encode()


def validate(data):
    check(
        data["tasks"] == 418
        and data["documents"] == 55
        and data["calls"] == 941
        and data["groups"] == 192,
        "dev totals",
    )
    check(
        sum(r["n"] for r in data["changes"] if r["action"] == "preserve") == 418,
        "source migration",
    )
    for arm in ("which", "confirmed"):
        check(
            sum(r["n"] for r in data["changes"] if r["action"] == arm) == 111,
            "paired derivation",
        )
    check(sum(r["n"] for r in data["history"]) == 418, "prior judgments")
    for row in data["history"]:
        check(
            0
            <= row["strict_complete"]
            == row["v3_complete"] - row["new_loss"] + row["new_gain"]
            <= row["n"],
            "sensitivity",
        )
    for row in data["pairs"]:
        keys = ("series", "pair", "method")
        buckets = [a for a in data["classes"] if all(a[k] == row[k] for k in keys)]
        check(
            len(buckets) == 3
            and {b["outcome"] for b in buckets} == set(LABELS)
            and sum(a["tasks"] for a in buckets) == row["tasks"],
            "class coverage",
        )
        check(
            row["left"] == row["both"] + row["lost"]
            and row["right"] == row["both"] + row["gained"]
            and row["right"] + row["value"] + row["context"] + row["boundary"]
            == row["tasks"],
            "proof arithmetic",
        )
        if row["pair"] == "BD":
            check(row["left"] == row["right"] == row["both"], "B and D coverage")
        if row["pair"] in ("AB", "CD"):
            check(
                row["identical"] + row["informative_sets"] == row["compatible"],
                "reduction denominator",
            )
    ctx = data["context"]
    check(
        ctx["base"] + ctx["supplement"] == ctx["full"] and ctx["after"] == ctx["n"],
        "follow-up",
    )
    check(
        {k: len(v) for k, v in data["diagnostics"].items()}
        == dict(original=312, which=96, confirmed=96),
        "diagnostic inventory",
    )
    for arm, rows in data["diagnostics"].items():
        for row in rows:
            check(
                row["part"] == "dev" and (arm == "original" or row["series"] == "I"),
                "no other splits",
            )
            check(
                all(0 <= h <= n and 0 <= b <= n for n, h, b in row["clusters"]),
                "bad cluster",
            )
    for path, raw in tables(data).items():
        check(path.read_bytes() == raw, "derived file drift")
    milestone = read(HERE / "launch.json")
    check(
        milestone["probes"]["calls"] == 2
        and milestone["dev"]["calls"] == 2 * milestone["pairs"] == 4
        and milestone["comparison"] == "pending",
        "launch evidence",
    )
    for k in ("dev", "probes"):
        c = milestone[k]
        check(
            c["total"] == c["input"] + c["output"] and 0 <= c["cached"] <= c["input"],
            "token arithmetic",
        )


if __name__ == "__main__":
    sys.addaudithook(offline)
    check(len(sys.argv) == 1, "usage: verify.py")
    check(checksums() == CHECKSUMS.read_bytes(), "published checksums")
    frozen()
    for name, digest in SOURCE.items():
        check(sha((EXP / name).read_bytes()) == digest, "source drift")
    result = unittest.TextTestRunner().run(
        unittest.defaultTestLoader.loadTestsFromModule(test_contract)
    )
    check(result.wasSuccessful(), "regression")
    validate(read(AGG))
    print(
        "WKA-01D public replay OK, 418 originals, 222 paired forms, 504 diagnostics, launch only"
    )
