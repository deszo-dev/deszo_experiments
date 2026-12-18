"""Offline launch audit. No labels, client processes or network."""

import argparse
from collections import Counter, defaultdict
from contextlib import redirect_stdout
import csv
import io
import sys
import unittest

import source as s
from source import check, read, digest, packet, parse, sha
import run
from routing import assess
from controls import audit_synthetic

REPORTS = s.ROOT / "reports"
START_CSV = REPORTS / "WKA-01-PILOT-R-start.csv"
SUMS = REPORTS / "WKA-01-PILOT-R.sha256"


def offline(event, args):
    if event.startswith(("socket.", "subprocess.", "os.system")):
        raise PermissionError("offline verification")


def public_plan():
    with (REPORTS / "WKA-01-PILOT-pairs.csv").open(encoding="utf8") as f:
        groups = [
            dict(
                pair=int(r["pair"]),
                family=int(r["family"]),
                series=r["series"],
                n=int(r["n"]),
            )
            for r in csv.DictReader(f)
        ]
    plan = s.order(groups)
    check(len(plan) == 56 and sum(g["n"] for g in plan) == 261, "plan")
    for series, expected in [("F", (31, 186, 35, 16)), ("I", (25, 75, 6, 13))]:
        rows = [r for r in plan if r["series"] == series]
        calls = sum(r["n"] + 1 for r in plan[:7] if r["series"] == series)
        check(
            (
                len(rows),
                sum(r["n"] for r in rows),
                calls,
                sum(r["order"] == "AC" for r in rows),
            )
            == expected,
            "stratum",
        )
    orders = defaultdict(list)
    for row in plan:
        orders[row["family"]].append(row["order"])
    check(
        all(all(a != b for a, b in zip(v, v[1:])) for v in orders.values()),
        "family balance",
    )
    return plan


def launch_counts():
    """Only the fixed initial slice. No rankings, excerpts, IDs or record links."""
    items = [
        ("preflight", "F", [read(s.VAULT / "preflight-1/probe/journal/F/1/log.json")]),
        ("probe", "F", [read(run.PROBE / "log/F")]),
        ("probe", "I", [read(run.PROBE / "log/I")]),
    ]
    for pair, series in ((1, "F"), (4, "I")):
        for mode in "AC":
            files = sorted(run.LOG.glob(f"{pair:02d}-{mode}-*/*/log.json"))
            items.append(("checkpoint_" + mode, series, [read(p) for p in files]))
    result = []
    for stage, series, logs in items:
        usages = [r["usage"] for r in logs if r["usage"]]
        result.append(
            dict(
                stage=stage,
                series=series,
                attempts=len(logs),
                sent=sum(r["sent"] for r in logs),
                valid=sum(r["status"] == "ok" for r in logs),
                input=sum(u["inputTokens"] for u in usages) if usages else None,
                cached=sum(u["cachedInputTokens"] for u in usages) if usages else None,
                output=sum(u["outputTokens"] for u in usages) if usages else None,
                tokens=sum(u["totalTokens"] for u in usages) if usages else None,
                process_ms=sum(round(r["elapsed"] * 1000) for r in logs),
                turn_ms=sum(round(r["seconds"] * 1000) for r in logs),
            )
        )
    text = io.StringIO()
    writer = csv.DictWriter(text, fieldnames=list(result[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(result)
    return text.getvalue().encode()


def verify_launch():
    with START_CSV.open(encoding="utf8") as f:
        rows = list(csv.DictReader(f))
    check(
        [r["stage"] for r in rows]
        == ["preflight", "probe", "probe"] + ["checkpoint_A", "checkpoint_C"] * 2,
        "launch scope",
    )
    check(rows[0]["sent"] == "0" and rows[0]["tokens"] == "", "preflight spend")
    for r in rows[1:]:
        check(
            0 <= int(r["cached"]) <= int(r["input"])
            and int(r["input"]) + int(r["output"]) == int(r["tokens"])
            and int(r["attempts"]) >= int(r["sent"]) == int(r["valid"])
            and 0 <= int(r["turn_ms"]) <= int(r["process_ms"]),
            "launch arithmetic",
        )
    check(
        sum(int(r["tokens"]) for r in rows[1:3]) == 14366
        and [int(r["valid"]) for r in rows[3:]] == [6, 1, 2, 1]
        and sum(int(r["tokens"]) for r in rows[3:]) == 70487,
        "reported totals",
    )


def verify_files():
    expected = {
        p.relative_to(s.ROOT).as_posix() for p in s.HERE.iterdir() if p.is_file()
    }
    expected |= set(s.DEPENDENCIES)
    expected |= {
        "reports/WKA-01-PILOT-pairs.csv",
        "reports/WKA-01-PILOT-R-start.csv",
        "reports/WKA-01-PILOT-R.md",
    }
    for line in SUMS.read_text("ascii").splitlines():
        value, name = line.split("  ")
        check(name in expected and digest(s.ROOT / name) == value, "checksum " + name)
        expected.remove(name)
    check(not expected, "incomplete checksums")


def local(plan):
    s.frozen()
    check(read(s.PLAN) == s.build(), "allowlist changed")
    check(read(run.READY)["sha"] == run.tree(run.PROBE), "probe drift")
    audit_synthetic(run.PROBE)
    check(launch_counts() == START_CSV.read_bytes(), "launch calculations")
    sessions = {read(run.PROBE / "log" / side)["session_sha"] for side in "FI"}
    sealed = s.SEAL.exists()
    if sealed:
        seal = read(s.SEAL)
        check(
            seal["registration"] == digest(s.FREEZE)
            and seal["schedule"] == digest(s.PLAN)
            and seal["probe"] == digest(run.READY)
            and seal["responses"] == run.tree(run.LOG)
            and seal["routes"] == run.tree(run.ROUTES),
            "sealed files changed",
        )
    verified = Counter()
    for g, public in zip(read(s.PLAN), plan, strict=True):
        check(
            all(g[k] == public[k] for k in ("pair", "series", "order"))
            and len(g["tasks"]) == public["n"],
            "public/private schedule mismatch",
        )
        decision = run.ROUTES / f"{g['pair']:02d}-decision.json"
        route = run.ROUTES / f"{g['pair']:02d}.json"
        for mode in "ACH":
            for i, job in enumerate(g["calls"]["A" if mode == "H" else mode]):
                folder = run.LOG / run.name(g, mode, i)
                if not (folder / "locations.json").exists():
                    continue
                if mode == "H":
                    check(
                        decision.exists()
                        and read(decision)["assigned"] == len(g["tasks"])
                        and read(route)["reasons"],
                        "unassigned repeat",
                    )
                accepted = read(folder / "accepted.json")
                reservation = read(folder / "reservation.json")
                attempt = folder / str(accepted["attempt"])
                raw, answer = s.request(job), (attempt / "answer").read_bytes()
                log = read(attempt / "log.json")
                check(
                    reservation["attempt"] == accepted["attempt"]
                    and reservation["request"] == sha(raw)
                    and accepted["answer"] == sha(answer)
                    and log["sent"]
                    and log["status"] == "ok"
                    and log["session_sha"] not in sessions,
                    "dispatch record",
                )
                sessions.add(log["session_sha"])
                run.technical(
                    log, answer, raw, g["credit"] if g["series"] == "I" else ""
                )
                req = packet(raw)
                result = assess(req, parse(answer, req), g["sha"])
                check(result["locations"] == read(folder / "locations.json"), "locator")
                if mode == "C" and (sealed or route.exists()):
                    recorded = read(route)
                    check(
                        recorded["response"] == sha(answer)
                        and all(recorded[k] == result[k] for k in ("flags", "reasons")),
                        "selector drift",
                    )
                verified[mode] += 1
    print("Checked completed calls", dict(verified), "sealed", sealed)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--local", action="store_true")
    opt = p.parse_args()
    sys.addaudithook(offline)
    verify_files()
    plan = public_plan()
    verify_launch()
    tests = unittest.defaultTestLoader.discover(str(s.HERE), pattern="test_repeat.py")
    with redirect_stdout(io.StringIO()):
        result = unittest.TextTestRunner().run(tests)
    check(result.wasSuccessful() and result.testsRun >= 12, "synthetic controls")
    print("Launch checks OK. 56 groups, 317 base calls, 41 diagnostic calls included.")
    if opt.local:
        local(plan)


if __name__ == "__main__":
    main()
