"""Offline audit of the D2 workload, full proofs, deadlines and raw paired measurements."""

import argparse
import json
import math
import re
import subprocess
import statistics
from pathlib import Path

from fixtures import scaling
from fixtures.generate import ROOT, encode, sha
from harness.check import require
from harness.kg05_stack import MODES


def sources():
    paths = []
    for folder in ("harness", "fixtures", "adapters", "kg-00"):
        paths.extend(
            f
            for f in (ROOT / folder).rglob("*")
            if f.is_file()
            and f.suffix
            in (".rs", ".sql", ".java", ".py", ".json", ".toml", ".lock", ".txt")
        )
    paths.extend([ROOT / "Cargo.toml", ROOT / "Cargo.lock", ROOT / "PROTOCOL.md"])
    return {
        p.relative_to(ROOT).as_posix(): sha(p.read_bytes().replace(b"\r\n", b"\n"))
        for p in sorted(paths)
        if "generated" not in p.parts and "target" not in p.parts
    }


def verify_sources(manifest):
    """Validate the pinned source tree even after the working tree evolves."""
    revision = manifest["commit"]
    require(
        re.fullmatch("[0-9a-f]{40}", revision) and not manifest["dirty"],
        "clean revision",
    )
    prefix = (
        subprocess.check_output(["git", "rev-parse", "--show-prefix"], cwd=ROOT)
        .decode()
        .strip()
    )
    paths = (
        subprocess.check_output(
            [
                "git",
                "ls-tree",
                "-r",
                "--name-only",
                revision,
                "--",
                "harness",
                "fixtures",
                "adapters",
                "kg-00",
                "Cargo.toml",
                "Cargo.lock",
                "PROTOCOL.md",
            ],
            cwd=ROOT,
        )
        .decode()
        .splitlines()
    )
    names = [
        p
        for p in paths
        if Path(p).suffix
        in (".rs", ".sql", ".java", ".py", ".json", ".toml", ".lock", ".txt", ".md")
        and ("generated" not in Path(p).parts and "target" not in Path(p).parts)
        and (not p.endswith(".md") or p == "PROTOCOL.md")
    ]
    require(set(names) == set(manifest["sources"]), "source list")
    keys = "".join(f"{revision}:{prefix}{p}\n" for p in names)
    blobs = subprocess.check_output(
        ["git", "cat-file", "--batch"], cwd=ROOT, input=keys.encode()
    )
    for name in names:
        header, blobs = blobs.split(b"\n", 1)
        oid, kind, length = header.split()
        n = int(length)
        require(
            kind == b"blob"
            and sha(blobs[:n].replace(b"\r\n", b"\n")) == manifest["sources"][name],
            f"revision mismatch {name}",
        )
        blobs = blobs[n + 1 :]
    require(not blobs, "extra Git data")


def verify_answers(payload, gold, answers, witnesses=None):
    # Reconstruct every witness from the input, independently of the seven readers.
    required = ("assertions", "observations", "evidence", "versions", "sources")
    tables = {k: {} for k in required}
    for line in payload.splitlines():
        data = json.loads(line)["tables"]
        for k in required:
            tables[k].update((r["id"], r) for r in data[k])
    for key, a in answers.items():
        expect = gold[key]
        label = expect["status"]
        require(
            a["requirement"] == key
            and a["subject"] == expect["subject"]
            and a["snapshot"] == "K2"
            and a["id"] == sha(encode({k: v for k, v in a.items() if k != "id"})),
            "answer identity",
        )
        require(
            a["status"] == label and a["fallback"] is False,
            f"{a['subject']} expected {label}, got {a['status']}",
        )
        require(
            len(a["proof"])
            == {"SATISFIED": 1, "CONFLICT": 2, "MISSING": 0, "STALE": 0}[label],
            "proof count",
        )
        if label in ("SATISFIED", "CONFLICT"):
            depth = expect["depth"]
            path = [f"d2-leaf-{depth}"] + [
                f"d2-step-{j}" for j in range(17 - depth, 16)
            ]
            require(
                a["edges"] == [dict(id=x, version=1) for x in path],
                "ordered hierarchy witness",
            )
        for w in a["proof"]:
            if witnesses is not None:
                require(
                    witnesses.get(w["observation"]) == (a["subject"], sha(encode(w))),
                    "broken proof chain",
                )
                continue
            obs = tables["observations"][w["observation"]]
            assertion = tables["assertions"][obs["assertion"]]
            body = assertion["body"]
            ev = tables["evidence"][obs["evidence"]]
            version = tables["versions"][ev["version"]]
            src = tables["sources"][version["source"]]
            require(
                body["subject_id"] == a["subject"]
                and body["access_scope"] == src["access"] == "public_fixture"
                and w
                == dict(
                    assertion=assertion["id"],
                    observation=obs["id"],
                    evidence=ev["id"],
                    source_version=version["id"],
                    source=src["id"],
                    origin=src["origin"],
                    object=body["object"],
                    polarity=body["polarity"],
                    quantifier=body["quantifier"],
                ),
                "broken proof chain",
            )


def validate_load(engine, rows, meta):
    require(
        [row["event"] for row in rows] == ["write", "write", "loaded"],
        "incomplete load",
    )
    require(
        [row["position"] for row in rows[:2]] == [1, 2]
        and [row["assertions"] for row in rows[:2]] == [meta["assertions"] - 100, 100],
        "write stages",
    )
    require(rows[-1]["records"] == meta["records"], f"{engine} roundtrip")
    if engine == "B1-C":
        require(
            all(r["details"]["closure_rows"] > 0 for r in rows[:2]), "empty closure"
        )


def validate_samples(spec, answers, rows):
    require(len(rows) == len(spec["schedule"]), "missing samples")
    selected = set()
    for seq, (row, step) in enumerate(zip(rows, spec["schedule"], strict=True)):
        width = step["width"]
        ordered = [
            spec["queries"][(step["start"] + j) % len(spec["queries"])]["id"]
            for j in range(width)
        ]
        selected.update(ordered)
        encoded = encode([answers[k] for k in ordered])
        require(
            row["event"] == "sample"
            and row["seq"] == seq
            and row["count"] == width == len(set(ordered))
            and row["proofs"] == sum(len(answers[k]["proof"]) for k in ordered)
            and row["answers_sha256"] == sha(encoded)
            and row["bytes"] == len(encoded),
            "sample binding",
        )
        require(
            0 < row["read_us"] <= row["elapsed_us"] <= spec["deadline_ms"] * 1000,
            "clock/deadline",
        )
    require(selected == set(answers), "answer coverage")


def summary(spec, rows, db):
    result = {}
    for width in spec["widths"]:
        chosen = [
            r
            for r, s in zip(rows, spec["schedule"], strict=True)
            if s["kind"] == "sample" and s["width"] == width
        ]
        times = sorted(row["elapsed_us"] for row in chosen)
        item = dict(
            n=len(times),
            min_us=min(times),
            median_us=statistics.median(times),
            max_us=max(times),
            companies_per_s=round(width * len(times) * 1e6 / sum(times), 3),
            output_bytes=sum(row["bytes"] for row in chosen),
        )
        if spec["profile"] == "confirm":
            item["trials"] = []
            for trial in (1, 2, 3):
                t = sorted(
                    r["elapsed_us"]
                    for r, s in zip(rows, spec["schedule"], strict=True)
                    if s["trial"] == trial
                    and s["kind"] == "sample"
                    and s["width"] == width
                )
                require(len(t) >= 100, "trial size")
                item["trials"].append(
                    {
                        "p" + str(p): t[math.ceil(len(t) * p / 100) - 1]
                        for p in (50, 95, 99)
                    }
                )
        result[str(width)] = item
    peak = max(r["usage"]["peak_bytes"] for r in rows)
    return dict(
        widths=result,
        restart_us=rows[0]["elapsed_us"],
        worker_peak_bytes=peak,
        db_usage=db,
        peak_upper_bytes=peak + (db["peak_bytes"] if db else 0),
        worker_cpu_us=rows[-1]["usage"]["cpu_us"],
        timeouts=0,
        errors=0,
        partial=0,
    )


def comparison(arms):
    """Report adjacent observed changes. Do not interpolate or assume monotonicity."""
    result = {}
    for engine in ("B2", "B3"):
        batch = arms[engine + "-B"]["widths"]
        targeted = arms[engine + "-T"]["widths"]
        deltas = []
        changes = []
        for width in sorted(batch, key=int):
            b, t = batch[width], targeted[width]
            sign = t["median_us"] - b["median_us"]
            lower = "targeted" if sign < 0 else "batch" if sign > 0 else "equal"
            if deltas and deltas[-1]["lower_median"] != lower:
                changes.append([deltas[-1]["width"], int(width)])
            deltas.append(
                dict(
                    width=int(width),
                    lower_median=lower,
                    targeted_over_batch=round(t["median_us"] / b["median_us"], 6),
                    ranges_overlap=max(t["min_us"], b["min_us"])
                    <= min(t["max_us"], b["max_us"]),
                )
            )
        result[engine] = dict(points=deltas, median_changes=changes)
    return result


def read_lines(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def forecast(m):
    """Linear planning estimates only, with no extrapolation of query latency."""
    size = m["fixture"]["assertions"]
    limits = m["environment"]["allocation"]["harness"]
    worker = limits["memory_mib"] * 2**20
    stage = 112 * 2**20
    rows = {}
    for n in scaling.PLAN["datasets"]["D2_assertions"]:
        if n <= size:
            continue
        factor = n / size
        payload = math.ceil(m["fixture"]["input_bytes"] * factor)
        peak = math.ceil(m["arms"]["B2-B"]["worker_peak_bytes"] * factor)
        largest = math.ceil(
            max(e["closed"]["allocated_bytes"] for e in m["engines"].values()) * factor
        )
        reasons = []
        if payload > stage:
            reasons.append("stage")
        if peak > worker:
            reasons.append("B2-B client")
        if largest >= m["environment"]["storage"]["max_run_growth_gib"] * 2**30:
            reasons.append("disk")
        rows[str(n)] = dict(
            status="NOT RUN",
            companies=n // 25,
            projected_input_bytes=payload,
            stage_bytes=stage,
            projected_client_bytes=peak,
            client_limit_bytes=worker,
            projected_largest_closed_bytes=largest,
            over_budget=reasons,
        )
    return rows


def checksums(folder):
    return "".join(
        f"{sha(p.read_bytes())}  {p.name}\n"
        for p in sorted(folder.iterdir())
        if p.name != "SHA256SUMS"
    )


def review(folder):
    require(
        (folder / "SHA256SUMS").read_text(encoding="ascii") == checksums(folder),
        "artifact checksums",
    )
    m = json.loads((folder / "run.json").read_bytes())
    require(
        m["status"] == "PASS" and not m["dirty"],
        "run/source identity",
    )
    verify_sources(m)
    data, base, gold, meta = scaling.dataset(m["fixture"]["assertions"])
    require(meta == m["fixture"], "D2 fixture")
    spec = scaling.requests(base, m["widths"], m["profile"], m["deadline_ms"])
    require(sha(encode(spec)) == m["spec_sha256"], "request identity")
    answers = json.loads((folder / "answers.json").read_bytes())
    verify_answers(data, gold, answers)
    require(
        set(m["engines"]) == set(MODES)
        and set(m["arms"]) == {a for group in MODES.values() for a in group},
        "arm coverage",
    )
    for eng, arms in MODES.items():
        validate_load(eng, m["engines"][eng]["load"], meta)
        for arm in arms:
            rows = read_lines(folder / f"{arm}.jsonl")
            validate_samples(spec, answers, rows)
            stats = m["arms"][arm]
            require(summary(spec, rows, stats["db_usage"]) == stats, "summary mismatch")
            require(
                json.loads((folder / f"{arm}-plans.json").read_bytes()), "missing plan"
            )
    require(
        m["engines"]["B2"]["load"][-1]["projection"]
        == m["engines"]["B3"]["load"][-1]["projection"],
        "projection",
    )
    require(m["next_sizes"] == forecast(m), "capacity estimates")
    require(m["crossover"] == comparison(m["arms"]), "median comparison")
    require(
        (folder / "requests.json").read_bytes() == encode(spec) + b"\n",
        "workload order",
    )
    print(
        m["run"],
        len(answers),
        "answers,",
        len(spec["schedule"]),
        "calls per arm,",
        len(m["arms"]),
        "arms,",
        m["profile"],
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    review(parser.parse_args().folder)
