"""KG-05R. Paired early filtering, root cardinality and closure refresh."""

import argparse
import json
from pathlib import Path
from statistics import median
from fixtures import scaling
from fixtures.generate import Corpus, P, encode, sha
from harness import (
    kg05b_data as data,
    kg05_review as audit,
    kg05b_review as grouped,
    kg05_stack as stack,
)
from harness.experiment import Experiment, PLAN, read
from harness.check import require

CFG = PLAN["kg05r"]


def directory():
    """Exercise the 400k-company registration and the first complete facts page."""
    counts = []
    parts = []
    for k, last, rows in scaling.chunks(10_000_000):
        raw = encode(
            [
                k,
                last,
                dict(
                    policy={key: v for key, v in P.items() if key != "time_vectors"},
                    tables=rows,
                    queries=[],
                ),
            ]
        )
        require(len(raw) <= 32 * 2**20 and k == 1 and not last, "10M registry part")
        counts.append(sum(x["kind"] == "company" for x in rows["entities"]))
        parts.append(dict(bytes=len(raw), sha256=sha(raw)))
        if rows["assertions"]:
            break
    require(sum(counts) == 400000 and len(parts) == 21, "registry prefix")
    return dict(companies=counts, parts=parts, max_bytes=max(p["bytes"] for p in parts))


def updates(policy):
    changes = []
    for n in CFG["closure_changes"]:
        c = Corpus()
        for i in range(n):
            c.edge(f"added-{i}", "class:level15", f"class:term{i}", "subclass_of")
            c.rows["relations"][-1].update(at=3, recorded_at="2026-12-03T00:00:00Z")
        changes.append(c.rows["relations"])
    return dict(policy=policy, changes=changes, repeats=CFG["change_repeats"])


def refresh_stats(rows):
    stats = {}
    keys = [
        (n, t) for n in CFG["closure_changes"] for t in range(CFG["change_repeats"])
    ]
    require([(e["edges"], e["trial"]) for e in rows] == keys, "refresh coverage")
    for r in rows:
        d = r["details"]
        require(
            r["event"] == "refresh"
            and r["difference"] == 0
            and d["closure_rows"] > r["before"] > 0
            and 0 < d["build_us"] <= r["write_build_us"],
            "refresh consistency",
        )
    for n in CFG["closure_changes"]:
        series = [r for r in rows if r["edges"] == n]
        stats[str(n)] = dict(
            before=series[0]["before"],
            after=series[0]["details"]["closure_rows"],
            build_us=median(r["details"]["build_us"] for r in series),
            write_build_us=median(r["write_build_us"] for r in series),
        )
    return stats


def measure(arm, spec, gold, fixture, answers, samples, details, db):
    stats = grouped.validate_read(arm, spec, answers, samples, details, fixture, db)
    filtered = arm.startswith("B1-F")
    require(
        ("eligible AS MATERIALIZED" in details["plans"]["proof"]["query"]) == filtered,
        "reader SQL",
    )
    for s, (t,) in zip(spec["schedule"], details["traces"], strict=True):
        chosen = [
            gold[spec["queries"][(s["start"] + i) % len(gold)]["id"]]
            for i in range(s["width"])
        ]
        expected = sum(
            g["observations"]
            + (int(g["status"] == "CONFLICT") if filtered else g["facts"] - 1)
            for g in chosen
        )
        require(t["proof_rows"] == expected, "evidence selection")
    for w, summary in stats["widths"].items():
        sel = [
            t[0]
            for s, t in zip(spec["schedule"], details["traces"], strict=True)
            if s["kind"] == "sample" and s["width"] == int(w)
        ]
        summary["rows"] = sum(t["proof_rows"] for t in sel)
        summary["roots"] = [t["unique"] for t in sel]
    return stats


def run(record):
    exp = Experiment("KG-05R", record)
    exp.m["directory"] = directory()
    print(
        "10M directory + first data page", exp.m["directory"]["max_bytes"], flush=True
    )
    exp.m["cases"] = {}
    for i, n in enumerate(CFG["roots"]):
        prefix = f"r{n}"
        stream = exp.work / "stream.ndjson"
        base, gold, fixture, proofs = data.prepare(
            CFG["assertions"], False, stream, roots=n
        )
        spec = data.requests(base, False, CFG["widths"])
        request = exp.work / "requests.json"
        request.write_bytes(encode(spec))
        case = exp.m["cases"][str(n)] = dict(
            fixture=fixture, arms={}, request=sha(encode(spec))
        )
        with exp.store(prefix):
            rows = audit.read_lines(exp.call("B1-C", "load", stream, prefix + "-load"))
            grouped.validate_load("B1-C", fixture, rows)
            case.update(load=rows, closed=stack.closed(exp.name, "B1-C", exp.volume))
            baseline = None
            order = CFG["arms"] if i % 2 == 0 else list(reversed(CFG["arms"]))
            case["order"] = order
            for arm in order:
                key = prefix + "-" + arm.lower()
                rows = audit.read_lines(exp.call(arm, "read", request, key))
                details = rows.pop()
                result = rows.pop()
                require(result["event"] == "answers", "answer event")
                answers = result["by_id"]
                audit.verify_answers(b"", gold, answers, proofs)
                if baseline is None:
                    exp.output(prefix + "-answers.json", answers)
                    baseline = answers
                require(answers == baseline, "filtered answers changed")
                case["arms"][arm] = measure(
                    arm, spec, gold, fixture, answers, rows, details, exp.m["db"][key]
                )
                exp.output(key + ".json", dict(samples=rows, details=details))
                print(arm, case["arms"][arm]["widths"]["100"], flush=True)
            change = updates(base["policy"])
            request.write_bytes(encode(change))
            events = audit.read_lines(
                exp.call("B1-C", "refresh", request, prefix + "-refresh")
            )
            case.update(
                refresh=refresh_stats(events),
                changes=sha(encode(change)),
                events=events,
            )
        stream.unlink()
    exp.close(review)


def review(folder):
    m = read(folder, "KG-05R")
    require(
        m["directory"] == directory()
        and set(m["cases"]) == set(map(str, CFG["roots"])),
        "cases",
    )
    for n in CFG["roots"]:
        c = m["cases"][str(n)]
        base, gold, f, w = data.prepare(CFG["assertions"], False, roots=n)
        spec = data.requests(base, False, CFG["widths"])
        require(f == c["fixture"] and c["request"] == sha(encode(spec)), "D2 inputs")
        grouped.validate_load("B1-C", f, c["load"])
        a = json.loads((folder / f"r{n}-answers.json").read_bytes())
        audit.verify_answers(b"", gold, a, w)
        require(set(a) == set(gold) and set(c["arms"]) == set(CFG["arms"]), "coverage")
        for arm in CFG["arms"]:
            key = f"r{n}-" + arm.lower()
            entry = json.loads((folder / (key + ".json")).read_bytes())
            require(
                c["arms"][arm]
                == measure(
                    arm,
                    spec,
                    gold,
                    f,
                    a,
                    entry["samples"],
                    entry["details"],
                    m["db"][key],
                ),
                "measurements",
            )
        require(
            c["refresh"] == refresh_stats(c["events"])
            and c["changes"] == sha(encode(updates(base["policy"]))),
            "updates",
        )
    print(m["run"], "KG-05R PASS", flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--review", type=Path)
    p.add_argument("--record", action="store_true")
    args = p.parse_args()
    if args.review:
        review(args.review)
    else:
        run(args.record)
