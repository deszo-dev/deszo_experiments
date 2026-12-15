"""Run Q11 in an isolated PostgreSQL stack, or audit its artifacts offline."""

import argparse
import gzip
import json
from pathlib import Path
from time import monotonic

from fixtures.generate import encode, sha, PLAN as BASE
from fixtures.replay import PLAN, build
from harness.check import rate, require
from harness.experiment import Experiment, read
from harness.kg06_candidates import evaluate
from harness.kg06_metrics import compare, describe, latency, verdict
from harness.kg06_oracle import Timeline, verify_answer


def trajectory(spec, sc, arm, trial, stream):
    state = Timeline(spec)
    digest, rows = [], []
    key = (trial, sc["unknown"], arm)
    clocks = {k: [] for k in ("sql_us", "read_us", "elapsed_us")}
    for seq, step in enumerate(sc["steps"]):
        event = json.loads(next(stream))
        require(
            (event["trial"], event["unknown"], event["arm"]) == key
            and event["event"] == "step"
            and event["seq"] == seq,
            "trajectory position",
        )
        require(
            all(type(event[k]) is int for k in clocks)
            and 0 <= event["sql_us"] <= event["read_us"] <= event["elapsed_us"],
            "timings",
        )
        for k, v in clocks.items():
            v.append(event[k])
        gold, added = verify_answer(state, step, arm, event)
        a = event["answer"]
        digest.append(a["id"])
        rows.append(
            dict(
                id=a["requirement"],
                episode=step["episode"],
                group=step["group"],
                send=a["dispatch"] == "SEND_A",
                covered=not a["need_search"],
                status=a["status"],
                eligible=not gold["need_search"],
                required=gold["dispatch"] == "SEND_A",
                gold=gold["status"],
                outcome=(
                    step["write"]["attempts"][0]["result"] if event["written"] else None
                ),
                reason=a["reason"],
                bytes=added,
            )
        )
    end = json.loads(next(stream))
    require(
        end["event"] == "trajectory"
        and (end["trial"], end["unknown"], end["arm"]) == key
        and end["decisions"] == sha(encode(digest))
        and end["records"] == state.records(),
        "round trip or digest",
    )
    timing = {k: latency(v) for k, v in clocks.items()}
    return rows, dict(decisions=end["decisions"], records=end["records"]), timing


def score(spec, stream):
    require(
        PLAN["unknown_fractions"] == BASE["KG06_unknown_version_fractions"]
        and PLAN["threshold"] == BASE["quality"]["H5_dispatch_saving_fraction_min"],
        "frozen plan",
    )
    scenarios = {}
    for trial in range(1, PLAN["replays"] + 1):
        for sc in spec["scenarios"]:
            key = str(sc["unknown"])
            rows, arms = {}, {}
            for arm in spec["arms"]:
                r, doc, timing = trajectory(spec, sc, arm, trial, stream)
                current = describe(r, arm)
                if trial == 1:
                    rows[arm] = r
                    arms[arm] = dict(summary=doc, timings=[timing], **current)
                else:
                    prior = scenarios[key]["arms"][arm]
                    require(
                        doc == prior["summary"]
                        and all(prior[k] == v for k, v in current.items()),
                        "changed decisions, proofs or storage on replay",
                    )
                    prior["timings"].append(timing)
                    prior["stability"] = rate(len(r), len(r))
            if trial == 1:
                scenarios[key] = compare(arms, rows)
    end = json.loads(next(stream))
    require(
        end["event"] == "complete" and next(stream, None) is None,
        "incomplete or extra output",
    )
    return dict(client=end["usage"], **verdict(scenarios))


def run(record):
    exp = Experiment("KG-06", record)
    spec = build()
    source = exp.work / "d3.json"
    raw = encode(spec)
    source.write_bytes(raw)
    exp.m.update(input_sha256=sha(raw), input_bytes=len(raw))
    (exp.out / "d3.json.gz").write_bytes(gzip.compress(raw, mtime=0))
    with exp.store("pg"):
        start = monotonic()
        result = exp.call("D3", "load", source, "replay")
        exp.m["wall_ms"] = round((monotonic() - start) * 1000)
    print("Verifying decisions and table hashes", flush=True)
    with result.open("rb") as f:
        metrics = score(spec, f)
    exp.output("metrics.json", metrics)
    exp.output("candidates.json", evaluate())
    (exp.out / "events.jsonl.gz").write_bytes(
        gzip.compress(result.read_bytes(), mtime=0)
    )
    exp.close(review)
    print("H5", metrics["H5"], metrics["primary"], flush=True)


def review(folder):
    m = read(folder, "KG-06")
    spec = build()
    raw = encode(spec)
    require(
        m["input_sha256"] == sha(raw)
        and m["input_bytes"] == len(raw)
        and gzip.decompress((folder / "d3.json.gz").read_bytes()) == raw,
        "D3 timeline",
    )
    with gzip.open(folder / "events.jsonl.gz", "rb") as stream:
        metrics = score(spec, stream)
    require(
        encode(metrics) + b"\n" == (folder / "metrics.json").read_bytes(), "statistics"
    )
    evaluate(json.loads((folder / "candidates.json").read_bytes()))
    print(m["run"], "KG-06 PASS", flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--record", action="store_true")
    p.add_argument("--review", type=Path)
    args = p.parse_args()
    if args.review:
        review(args.review)
    else:
        run(args.record)
