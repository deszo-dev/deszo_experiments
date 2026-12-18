"""Independent public check. No vault, Git, internet or account needed."""

from collections import Counter
import re
import unittest

from common import HERE, ROOT, REPORTS, read, sha, check
from summary import STEM, RECEIPT, CSV, PAIRS, pairs_csv, recalculate, metrics_csv

SUMS = REPORTS / (STEM + ".sha256")


def check_sums(sums, expected):
    lines = sums.read_text("ascii").splitlines()
    entries = {}
    for row in lines:
        digest, name = row.split("  ", 1)
        check(
            re.fullmatch("[0-9a-f]{64}", digest) and name not in entries,
            "invalid entry",
        )
        p = ROOT / name
        check(
            p.resolve().is_relative_to(ROOT)
            and not p.is_symlink()
            and name in expected,
            "bad path",
        )
        entries[name] = digest
        check(sha(p.read_bytes()) == digest, "checksum " + p.name)
    check(set(entries) == expected, "file list")
    return entries


def check_groups(groups):
    for series, n in [("F", 31), ("I", 25), ("S", 36)]:
        rows = [g for g in groups if g["series"] == series]
        check(
            len(rows) == n
            and all(
                g["order"] == ("A" if series == "S" else ("AC" if i % 2 == 0 else "CA"))
                for i, g in enumerate(rows)
            ),
            "alternation",
        )
        for g in rows:
            check(
                g["n"] == 6
                if series == "F"
                else g["n"] == 1
                if series == "S"
                else 2 <= g["n"] <= 5,
                "size",
            )
            check(
                set(g)
                == {
                    "series",
                    "pair",
                    "family",
                    "order",
                    "n",
                    "complete",
                    "won",
                    "lost",
                    *g["order"],
                },
                "group",
            )
            for m in g["order"]:
                a = g[m]
                check(
                    all(type(x) is int and x >= 0 for x in a.values()),
                    "non-numeric observation",
                )
                check(
                    g["n"] >= a["sent"] >= a["completed"] >= a["valid"] >= a["correct"]
                    and a["attempts"] >= a["calls"]
                    and a["input"] + a["output"] == a["tokens"],
                    "accounting",
                )
                check(
                    a["supported_proved"] <= a["meaningful"] <= a["direct"],
                    "impossible proof",
                )
                if m == "C":
                    check(a["valid"] in (0, g["n"]), "partial C")
    check(
        len({g["family"] for g in groups[:17]}) == 17
        and [g["series"] for g in groups[:2]] == ["F", "I"]
        and all(g["complete"] for g in groups[:2]),
        "pilot gate",
    )


def verify():
    from tables import sections

    expected = {p.relative_to(ROOT).as_posix() for p in HERE.iterdir() if p.is_file()}
    expected.update(
        p.relative_to(ROOT).as_posix()
        for p in [CSV, PAIRS, RECEIPT, REPORTS / (STEM + ".md")]
    )
    check_sums(SUMS, expected)
    from run import sources

    check_sums(HERE / "freeze.sha256", set(sources()))
    data = read(RECEIPT)
    technical = data["technical"]
    check(
        technical["verified_echoes"] == technical["authenticated_turns"] == data["sent"]
        and data["events"]["userMessage"]
        == data["events"]["agentMessage"]
        == data["sent"],
        "missing receipt",
    )
    check(
        technical["preflight_only"] + data["sent"]
        == sum(data["statuses"].values())
        == 353 - data["unattempted"] + data["retries"],
        "attempt coverage",
    )
    check_groups(data["groups"])
    panel = recalculate(data)
    report = (REPORTS / (STEM + ".md")).read_text("utf8")
    for name, content in sections(panel).items():
        check(report.count(content) == 1, "report table mismatch " + name)
    check(
        data["protocol"] == "5250c1c2bb06e80a6868d2ae2156f9f032c150cd", "registration"
    )
    check(pairs_csv(data["groups"]) == PAIRS.read_bytes(), "paired matrix")
    check(metrics_csv(panel) == CSV.read_bytes(), "aggregates")
    stats = [
        panel[s + "_plan"][m]
        for s, m in [("F", "A"), ("F", "C"), ("I", "A"), ("I", "C"), ("S", "A")]
    ]
    totals = Counter()
    statuses = Counter()
    for v in stats:
        totals.update(v["totals"])
        statuses.update(v["assessment"]["attempts"])
        check(
            v["totals"]["attempts"] == sum(v["assessment"]["attempts"].values()),
            "attempts",
        )
        check(
            v["totals"]["direct"]
            == sum(v["assessment"]["confusion"]["supported"].values()),
            "direct",
        )
    check(
        totals["planned_calls"] == 353
        and totals["attempts"] <= 365
        and totals["attempts"] == sum(data["statuses"].values())
        and statuses == data["statuses"]
        and totals["calls"] == data["sent"] == data["sessions"],
        "transport counts",
    )
    check(
        set(data["events"]) <= {"agentMessage", "reasoning", "userMessage"},
        "unexpected event",
    )
    print(
        "Public replay OK",
        totals["calls"],
        "sent",
        totals["valid"],
        "valid requirements",
        len(expected),
        "files",
    )


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.discover(str(HERE), "test_*.py")
    check(unittest.TextTestRunner().run(suite).wasSuccessful(), "unit tests")
    verify()
