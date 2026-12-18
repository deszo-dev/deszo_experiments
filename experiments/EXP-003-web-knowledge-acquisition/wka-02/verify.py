"""Public launch receipt, reproducible without private material, model or network."""

import csv
from io import StringIO
import sys
import unittest

from contract import ROOT, HERE, check, read, sha
from archive import gate, prepare, offline_guard
from fiction import suite
from launch import check_public
from rules import baseline, program, route

REPORTS = ROOT / "reports"
SUMS = REPORTS / "WKA-02.sha256"


def csv_bytes(rows):
    buf = StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue().encode()


def plans():
    d = read(REPORTS / "WKA-01-PILOT-counts.json")
    out = []
    for series, m, view in [
        ("F", "A", "F_plan"),
        ("F", "C", "F_plan"),
        ("I", "A", "I_all_plan"),
        ("I", "C", "I_plan"),
    ]:
        groups = [
            g
            for g in d["groups"]
            if g["series"] in ("IS" if series == "I" else "F") and m in g
        ]
        n = sum(g["n"] for g in groups)
        valid = sum(g[m]["valid"] for g in groups)
        out.append(
            dict(
                series=series,
                mode=m,
                families=len({g["family"] for g in groups}),
                positions=n,
                unavailable=n - valid,
                assessor=d["cohorts"][view][m]["changed"],
                verifier=valid,
            )
        )
    for series in ("valid", "mutant", "shared", "combined", "conflict"):
        rows = [r for r in suite() if r["series"] == series]
        jobs, _ = prepare(rows)
        out.append(
            dict(
                series=series,
                mode="single",
                families=len({r["family"] for r in rows}),
                positions=len(rows),
                unavailable=len(rows) - len(jobs),
                assessor=0,
                verifier=len(jobs),
            )
        )
    check(sum(row["assessor"] + row["verifier"] for row in out) == 751, "job plan")
    return out


def controls():
    matrix = []
    for r in suite():
        p = r["packet"]
        allowed = bool(gate(r))
        left = baseline(p, r["conflict"]) if allowed else None
        right = program(p, r["conflict"]) if allowed else None
        matrix.append(
            dict(
                case=r["id"],
                parent=r["parent"],
                family=r["family"],
                group=r["group"],
                series=r["series"],
                outcome=r["cls"],
                expected=r["truth"],
                coverage=r["coverage"],
                blocked=r["block"],
                V0=left["decision"] if allowed else "",
                V0_coverage=left["closure"] if allowed else "",
                V1=right["decision"] if allowed else "",
                V1_coverage=right["closure"] if allowed else "",
                reason=right["reason"] if allowed else "",
                V3_route=int(route(right)) if allowed else "",
            )
        )
    return matrix


def files():
    paths = [p for p in HERE.iterdir() if p.is_file()]
    paths += [
        REPORTS / f
        for f in (
            "WKA-02.md",
            "WKA-02-plan.md",
            "WKA-02-queue.csv",
            "WKA-02-controls.csv",
            "WKA-01-PILOT-counts.json",
        )
    ]
    return sorted(p.relative_to(ROOT).as_posix() for p in paths)


def inventory():
    lines = []
    for rel in files():
        path = ROOT / rel
        check(path.resolve().is_relative_to(ROOT) and not path.is_symlink(), "file")
        lines.append(f"{sha(path.read_bytes())}  {rel}\n")
    return "".join(lines).encode("ascii")


def main():
    sys.addaudithook(offline_guard)
    check_public()
    check(SUMS.read_bytes() == inventory(), "public inventory")
    check((REPORTS / "WKA-02-queue.csv").read_bytes() == csv_bytes(plans()), "plan")
    check(
        (REPORTS / "WKA-02-controls.csv").read_bytes() == csv_bytes(controls()),
        "controls",
    )
    tests = unittest.defaultTestLoader.discover(str(HERE), pattern="test_*.py")
    result = unittest.TextTestRunner().run(tests)
    check(result.wasSuccessful() and result.testsRun >= 14, "regression")
    print(
        "WKA-02 public launch evidence OK. 51 controls, 548 pilot records, 155 blind reassessments, 2 probes."
    )
    print("No private replay or model calls.")


if __name__ == "__main__":
    main()
