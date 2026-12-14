"""Build a traceable P0/P1 table from verified, separate fresh deployments."""

from collections import Counter
import argparse
import csv
import io

from verify import ROOT, secure, verify, read


def decision(arm, case, first, extra):
    raw = first["verdict"]
    retry = extra["verdict"] if extra else ""
    # A SPA returning its HTML shell does not establish a redirect. The port
    # change was successful. Only an explicit UI denial can close the other half.
    if (
        (arm, case) == ("A7", "O06b")
        and first.get("other_host") == 200
        and first.get("port_change") == "200"
    ):
        proven = (
            extra
            and extra.get("explicit_refusal")
            and extra.get("alternative_success")
            and extra.get("on_as")
        )
        return ("PASS" if proven and retry == "PASS" else "BLOCKED"), "html_shell"
    if (
        case == "I03"
        and raw == "NOT RUN"
        and not (extra and ("single_link" in extra or retry in ("PASS", "FAIL")))
    ):
        return raw, "no_link_roundtrip"
    if raw in ("PASS", "FAIL"):
        if retry in ("PASS", "FAIL") and raw != retry:
            return "BLOCKED", "conflicting_observations"
        return raw, "primary"
    if retry and retry != "NOT RUN":
        return retry, "supplement"
    return raw, "primary"


def report():
    arms = {}
    supplements = {}
    ranges = []
    focused = {}
    for kind, series in [("selection", arms), ("supplements", supplements)]:
        ids = (ROOT / ("iam-01/" + kind + ".txt")).read_text().split()
        for ref in ids:
            m, rows, _ = verify(ref)
            secure(
                (kind == "supplements") == (m.get("kind") == "supplement"), "run kind"
            )
            if m.get("focus"):
                pair = (m["arm"], m["focus"])
                secure(pair not in focused, "duplicate focused rerun")
                focused[pair] = (ref, rows[0])
            else:
                secure(m["arm"] not in series, "duplicate arm")
                series[m["arm"]] = (ref, {r["id"]: r for r in rows})
            ranges.append((m["started_utc"], m["finished_utc"]))
    secure(set(arms) == set(read(ROOT / "iam-01/profile.json")["arms"]), "coverage")
    secure(set(supplements) <= set(arms), "unknown candidate")
    ranges.sort()
    secure(all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:])), "overlap")
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(
        (
            "arm",
            "profile",
            "case",
            "primary_id",
            "primary",
            "supplement_id",
            "supplement",
            "verdict",
            "basis",
        )
    )
    totals = Counter()
    for arm, (ref, data) in arms.items():
        extra_ref, more = supplements.get(arm, ("", {}))
        counts = {"P0": Counter(), "P1": Counter()}
        for key, first in data.items():
            second = more.get(key, {})
            chosen = extra_ref
            if (arm, key) in focused:
                secure(
                    second.get("verdict") == "BLOCKED"
                    and second.get("reason") == "KeyError",
                    "only a recorded adapter error may be superseded here",
                )
                chosen, second = focused[(arm, key)]
            outcome, source = decision(arm, key, first, second)
            profile = first["profile"]
            writer.writerow(
                [
                    arm,
                    profile,
                    key,
                    ref,
                    first["verdict"],
                    chosen if second else "",
                    second.get("verdict", ""),
                    outcome,
                    source,
                ]
            )
            counts[profile][outcome] += 1
            totals[outcome] += 1
        print(arm, {k: dict(v) for k, v in counts.items()})
    print("Total", dict(totals))
    return buffer.getvalue()


def with_reserve(reviewed):
    ref = (ROOT / "iam-01/reserve/selection.txt").read_text().strip()
    m, items, _ = verify(ref)
    secure(m["arm"] == "A10" and m["kind"] == "reserve", "reserve selection")
    for group in ("selection", "supplements"):
        for run in (ROOT / f"iam-01/{group}.txt").read_text().split():
            prior = read(ROOT / "runs" / run / "manifest.json")
            secure(prior["finished_utc"] <= m["started_utc"], "reserve overlap")
    base = list(csv.DictReader(io.StringIO(reviewed)))
    secure(
        len([r for r in base if r["arm"] == "A9" and r["verdict"] == "BLOCKED"]) == 30,
        "unexpected replacement",
    )
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=list(base[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(r for r in base if r["arm"] != "A9")
    for row in items:
        writer.writerow(
            dict(
                arm="A10",
                profile=row["profile"],
                case=row["id"],
                primary_id=ref,
                primary=row["verdict"],
                verdict=row["verdict"],
                basis="reserve",
            )
        )
    data = list(csv.DictReader(io.StringIO(output.getvalue())))
    secure(
        len(data) == 150 and len({(x["arm"], x["case"]) for x in data}) == 150,
        "reserve matrix",
    )
    print(
        "A10",
        {
            p: dict(Counter(r["verdict"] for r in items if r["profile"] == p))
            for p in ("P0", "P1")
        },
    )
    print("With A10 replacing A9", dict(Counter(r["verdict"] for r in data)))
    return output.getvalue()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write-matrix", action="store_true")
    args = parser.parse_args()
    reviewed = report()
    for suffix, contents in [
        ("reviewed", reviewed),
        ("reserve", with_reserve(reviewed)),
    ]:
        csvfile = ROOT / f"reports/IAM-01-{suffix}.csv"
        if args.write_matrix:
            csvfile.write_text(contents, encoding="utf-8", newline="\n")
        else:
            secure(
                csvfile.read_text(encoding="utf-8") == contents,
                suffix + " CSV differs from evidence",
            )
