"""Aggregate A and C after verifying both committed answer inventories."""

from collections import Counter, defaultdict
import csv
import io
from pathlib import Path
import sys
import time
from archive import prior
from judge import grade, group
from local import OLD, check, digest, jsonl, lines, load, save
from reader import candidate, export, fetch, rows
from source import receipt
import seal
from matrix import matrix


def regression():
    labels = {**load(OLD / "gold/dev.json"), **load(OLD / "gold/blind.json")}
    old = {(x["id"], x["engine"], x["run"]): x for x in lines(OLD / "metrics.jsonl")}
    selected = load("profiles.json")["selection"]
    for log, r, buf in prior():
        k = log["id"]
        if k not in labels:
            continue
        previous = old[k, log["engine"], log["run"]]
        proof = receipt(r, buf)
        current = grade(
            r, labels[k], {p: candidate(r, log, *p, proof) for p in rows(r)}
        )
        for row in current["rows"]:
            row["legacy_original_and_oracle"] = row["row"] in previous["accepted"]
            if row["legacy_original_and_oracle"] != row["oracle_verified"]:
                row["old_reasons"] = previous["miss"]
            if row["reason"] and row["reason"].startswith("text_"):
                key = {tuple(b["pos"]): b for b in labels[k]["blocks"] if "pos" in b}
                row["changes"] = [
                    [b["pos"], key[tuple(b["pos"])]["text"], b["text"]]
                    for b in r["blocks"]
                    if b.get("pos", [])[:2] == row["row"]
                    and tuple(b["pos"]) in key
                    and key[tuple(b["pos"])]["text"] != b["text"]
                ]
        yield dict(
            **log,
            selected=selected[log["kind"]] == log["engine"],
            old_ok=previous["ok"],
            **current,
        )


def closed():
    check(
        digest("closed/gold.json") == load("freeze.json")["closed_gold"],
        "oracle_digest",
    )
    labels = load("closed/gold.json")
    for n in (1, 2):
        base = Path("results") / f"C{n}"
        candidates = list(export(base))
        check(jsonl(candidates) == (base / "candidates.jsonl").read_bytes(), "export")
        for job in lines(base / "attempts.jsonl"):
            if "address" in job:
                r, entry, proof = fetch(base, job["address"])
                views = {p: candidate(r, entry, *p, proof) for p in rows(r)}
            else:
                r, views = None, {}
            values = grade(r, labels[job["id"]], views)
            yield dict(
                id=job["id"], engine=job["engine"], kind=job["kind"], run=n, **values
            )


def table(rows):
    groups = defaultdict(list)
    for x in rows:
        groups[x["kind"], x["engine"], x["run"]].append(x)
    summaries = []
    for (kind, engine, n), subset in sorted(groups.items()):
        current = group(subset)
        other = {r["id"]: r["fingerprint"] for r in groups[kind, engine, 3 - n]}
        stable = all(other[r["id"]] == r["fingerprint"] for r in subset)
        jobs = [
            j
            for j in lines(Path("results") / f"C{n}" / "attempts.jsonl")
            if j["engine"] == engine
        ]
        check(len(jobs) == 8 == len(subset), "all layouts")
        costs = {
            k: sum(j[k] for j in jobs)
            for k in (
                "wall_us",
                "cpu_us",
                "io_read",
                "io_write",
                "input_bytes",
                "raw_bytes",
                "record_bytes",
                "candidate_bytes",
            )
        }
        costs.update(
            cold_us=sum(j["wall_us"] for j in jobs if j["phase"] == "cold"),
            warm_us=sum(j["wall_us"] for j in jobs if j["phase"] == "warm"),
            job_peak=max(j["job_peak"] for j in jobs),
            temp_peak=max(j["temp_peak"] for j in jobs),
        )
        success = (
            current["ok"] >= 0.9 * current["n"]
            and current["cer"] <= (0.05 if kind in ("scan", "mixed") else 0.01)
            and all(current[k] is None or current[k] >= 0.95 for k in ("h_f1", "l_f1"))
        )
        verdict = (
            "FAIL"
            if not stable or current["false_source"]
            else "PASS"
            if success
            else "PARTIAL GO"
            if current["versions"]
            else "FAIL"
        )
        summaries.append(
            dict(
                series="C",
                kind=kind,
                engine=engine,
                run=n,
                decision=verdict,
                repeatable=stable,
                **current,
                **costs,
            )
        )
    return summaries


def csvdata(rows):
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow(
            {
                k: "N/A" if v is None else round(v, 8) if isinstance(v, float) else v
                for k, v in row.items()
            }
        )
    return out.getvalue().encode()


def score(write=False):
    start = time.perf_counter_ns()
    cpu = time.process_time_ns()
    seal.validate()
    for p, h in load("freeze.json")["generators"].items():
        check(digest(Path("closed") / p) == h, "generator")
    a = list(regression())
    c = list(closed())
    check(len(a) == 240 and len(c) == 80, "scoring_coverage")
    check(
        set(load("closed/gold.json")) == set(load("closed/manifest.json")),
        "reference entries",
    )
    summary = table(c)
    reasons = []
    for row in c:
        for reason, count in Counter(
            x["reason"] or "exact" for x in row["rows"]
        ).items():
            reasons.append(
                dict(
                    id=row["id"],
                    engine=row["engine"],
                    run=row["run"],
                    reason=reason,
                    count=count,
                )
            )
    for ref, data in (
        ("judgements/A.jsonl", jsonl(a)),
        ("judgements/C.jsonl", jsonl(c)),
        ("judgements/losses.csv", csvdata(reasons)),
        ("../reports/WDA-03R.csv", csvdata(matrix(a, summary))),
    ):
        p = Path(ref)
        if write:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        else:
            check(p.read_bytes() == data, "replay " + ref)
    if write:
        save(
            "checks/evaluation-cost.json",
            dict(
                wall_us=(time.perf_counter_ns() - start) // 1000,
                cpu_us=(time.process_time_ns() - cpu) // 1000,
            ),
        )
    return a, summary


if __name__ == "__main__":
    a, summary = score("--write" in sys.argv)
    for n in (1, 2):
        selected = [v for v in a if v["selected"] and v["run"] == n]
        print("A", n, group(selected))
    print(
        "A changed",
        [
            v["id"]
            for v in a
            if any(
                x["legacy_original_and_oracle"] != x["oracle_verified"]
                for x in v["rows"]
            )
        ],
    )
    for row in summary:
        print(
            *(
                row[k]
                for k in (
                    "kind",
                    "engine",
                    "run",
                    "decision",
                    "ok",
                    "n",
                    "versions",
                    "h_f1",
                    "l_f1",
                    "cer",
                    "source",
                    "false_source",
                )
            )
        )
