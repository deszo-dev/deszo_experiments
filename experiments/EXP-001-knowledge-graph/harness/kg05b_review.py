"""Rebuild D2 and audit the evidence of a KG-05B/C/D run without a running DB."""

import argparse
import json
import math
from pathlib import Path
from fixtures.generate import ROOT, encode, sha
from harness import kg05_review as audit, kg05b_data as data, isolated as env
from harness.check import require

BASE = ROOT / "runs/exp001-kg05-4826a790c5ed"
PG = ("B1-TB", "B1-C-TB")
ENGINES = {"B1-C": PG, "B2": ("B2-U", "B2-TB"), "B3": ("B3-TB",)}
SIZES = {
    "flat": 10000,
    "branch": 10000,
    "confirm": 10000,
    "100k": 100000,
    "1m": 1000000,
}


def jobs(series, engine):
    if series == "confirm":
        require(engine == "B1-C", "confirmation engines")
        for t in (1, 2, 3):
            for c in (1, 4, 8):
                for a in (PG if t != 2 else reversed(PG)):
                    yield f"{a}-w1-c{c}-t{t}", a, [1], c, t
    else:
        widths = (
            [1, 4, 10, 16, 25, 50, 100]
            if SIZES[series] == 10000
            else [1, 10, 100, 1000]
        )
        for a in ENGINES[engine]:
            yield a, a, widths, 1, 0


def validate_load(engine, fixture, events):
    *chunks, loaded = events
    require(
        loaded["event"] == "loaded" and loaded["counts"] == fixture["counts"],
        "stored cardinality",
    )
    for i, (p, r) in enumerate(zip(fixture["parts"], chunks, strict=True)):
        require(
            r["event"] == "chunk"
            and r["sequence"] == i
            and r["write_us"] > 0
            and all(r[k] == p[k] for k in ("k", "last", "sha256", "bytes")),
            "chunk identity",
        )
        if engine == "B1-C" and r["last"]:
            require(r["details"]["closure_rows"] > 0, "empty closure")
    if engine in ("B2", "B3") and fixture["records"]:
        require(
            loaded["audit"]["records"] == fixture["records"], "graph document audit"
        )
    require(loaded["stream_us"] >= sum(r["write_us"] for r in chunks), "load clock")


def percentiles(times):
    times = sorted(times)
    return {
        "p" + str(p): times[math.ceil(len(times) * p / 100) - 1] for p in (50, 95, 99)
    }


def scans(plan):
    result = []

    def walk(node):
        if (
            node.get("Relation Name") == "Term"
            or node.get("Index Name") == "d2_term_code"
        ):
            result.append(
                dict(
                    node=node["Node Type"],
                    alias=node.get("Alias"),
                    index=node.get("Index Name"),
                    removed=node.get("Rows Removed by Filter", 0),
                )
            )
        for child in node.get("Plans", []):
            walk(child)

    walk(plan["plan"][0]["Plan"])
    return result


def validate_read(arm, spec, answers, rows, details, fixture, db):
    audit.validate_samples(spec, answers, rows)
    stats = audit.summary(spec | {"profile": "screen"}, rows, db)
    c = spec["concurrency"]
    require(
        details["event"] == "plans"
        and all(details["plans"][k] for k in ("proof", "paths")),
        "missing plans",
    )
    measured = []
    dispatch = []
    for step, row, traces in zip(
        spec["schedule"], rows, details["traces"], strict=True
    ):
        require(len(traces) == c, "worker count")
        for t in traces:
            require(
                0 < t["completion_us"] <= row["read_us"]
                and t["pages"] == math.ceil(step["width"] / c / 100)
                and 0 <= t["unique"] <= t["occurrences"]
                and t["path_queries"] <= min(t["unique"], t["pages"])
                and bool(t["path_queries"]) == bool(t["unique"]),
                "batch shape",
            )
        if step["kind"] == "sample":
            measured.append(row["elapsed_us"])
            dispatch.extend(t["completion_us"] for t in traces)
    if spec["profile"] == "confirm":
        require(len(measured) == 100 and len(dispatch) == 100 * c, "confirmation count")
        stats["wave_us"] = percentiles(measured)
        stats["completion_us"] = percentiles(dispatch)
    else:
        require("page" in details["plans"], "wide plan")
    if arm.startswith("B2"):
        stats["term_scans"] = {
            k: scans(details["plans"][k]) for k in ("proof", "paths")
        }
        stats["page_scans"] = {
            k: scans(details["plans"]["page"][k]) for k in ("proof", "paths")
        }
        require(("index" in details) == (arm == "B2-TB"), "index intervention")
        if arm == "B2-TB":
            require(
                details["index"]["bytes"] > 0 and details["index"]["elapsed_us"] > 0,
                "index",
            )
    if spec["branched"] and spec["profile"] == "screen":
        s = details["supply"]
        require(
            s["paths"] == fixture["suppliers"]
            and len(s["paths"]) > 0
            and len(s["elapsed_us"]) == 3
            and min(s["elapsed_us"]) > 0,
            "supplier paths",
        )
    else:
        require(details["supply"] is None, "unexpected supplier probe")
    return stats


def subset(spec, answers):
    q = spec["queries"]
    return {
        key: answers[key]
        for step in spec["schedule"]
        for j in range(step["width"])
        for key in [q[(step["start"] + j) % len(q)]["id"]]
    }


def review(folder):
    require(
        (folder / "SHA256SUMS").read_text(encoding="ascii") == audit.checksums(folder),
        "artifact checksums",
    )
    m = json.loads((folder / "run.json").read_bytes())
    require(m["status"] == "PASS" and m["phase_limit_s"] == 1800, "run status")
    audit.verify_sources(m)
    series = m["series"]
    base, gold, fixture, proofs = data.prepare(
        SIZES[series], series in ("branch", "confirm")
    )
    require(m["fixture"] == fixture, "D2 registry")
    answers = json.loads((folder / "answers.json").read_bytes())
    audit.verify_answers(b"", gold, answers, proofs)
    if series == "flat":
        require(
            answers == json.loads((BASE / "answers.json").read_bytes()),
            "KG-05A answers",
        )
    require(m["environment"] == env.ENV and m["engines"], "environment")
    for snap in m["space"].values():
        env.check_space(m["space"]["before"], snap)
    seen = set()
    expected = set()
    for engine, info in m["engines"].items():
        validate_load(engine, fixture, info["load"])
        for name, arm, widths, c, trial in jobs(series, engine):
            expected.add(name)
            spec = data.requests(base, fixture["branched"], widths, c, trial)
            sample = subset(spec, answers)
            seen.update(sample)
            item = m["arms"][name]
            details = json.loads((folder / (name + "-details.json")).read_bytes())
            rows = audit.read_lines(folder / (name + ".jsonl"))
            stats = validate_read(
                arm, spec, sample, rows, details, fixture, item["summary"]["db_usage"]
            )
            require(
                stats == item["summary"]
                and item["spec_sha256"] == sha(encode(spec))
                and item["schedule"] == spec["schedule"],
                "schedule or statistics",
            )
    require(
        expected == set(m["arms"]) and seen == set(answers), "arm or answer coverage"
    )
    if {"B2", "B3"} <= set(m["engines"]) and fixture["records"]:
        require(
            m["engines"]["B2"]["load"][-1]["audit"]["projection"]
            == m["engines"]["B3"]["load"][-1]["audit"]["projection"],
            "projection mismatch",
        )
    print(
        m["run"],
        series,
        len(answers),
        "answers,",
        len(expected),
        "phases PASS",
        flush=True,
    )
    return m


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    review(parser.parse_args().folder)
