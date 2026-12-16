"""Derive the public decision tables from aggregate counts only, with stdlib."""

import csv
import io
import json
from common import EXP, HERE, REPORTS, sha, get, check
from feasibility import LABELS, PAIRS, forecast
from diagnostics import statistics


def csv_bytes(rows, first=""):
    buf = io.StringIO()
    keys = first.split()
    keys.extend(k for k in rows[0] if k not in keys)
    writer = csv.DictWriter(buf, fieldnames=keys, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue().encode()


def rate(num, n, percent):
    return None if not n else "PASS" if 100 * num >= percent * n else "FAIL"


def decisions(data):
    result = []
    for raw in data["pairs"]:
        s, p = raw["series"], raw["pair"]
        r = dict(raw)
        blind = data["review"][s + "/dev"]
        n = r["tasks"]
        tests = ["all"] if s != "K" else LABELS
        fresh = data["sealed"]["F" if s == "K" else s]
        for test in tests:
            per = r[test] if test != "all" else n
            fam = r[test + "_families"] if test != "all" else r["families"]
            pool = fresh["possible_tasks"]
            result.append(
                dict(
                    **r,
                    gate=test,
                    gate_tasks=per,
                    gate_families=fam,
                    dev_need_families=max(0, 5 - fam),
                    dev_need_tasks=max(0, 20 - per),
                    raw_n=blind["n"],
                    raw_outcome=blind["outcome"],
                    raw_semantics=blind["semantics"],
                    raw_complete=blind["complete"],
                    agreement95=rate(blind["outcome"], blind["n"], 95),
                    justification90=rate(blind["complete"], blind["n"], 90),
                    needed_complete=max(
                        0, (9 * blind["n"] + 9) // 10 - blind["complete"]
                    ),
                    proof90=rate(r["both"], n, 90),
                    reduction80=(
                        rate(r["saved20"], r["compatible"], 80)
                        if p in ("AB", "CD")
                        else None
                    ),
                    fresh="SEALED" if fresh["tasks"] else "NO SOURCE",
                    fresh_max_families=fresh["possible_families"],
                    fresh_max_tasks=pool,
                    fresh_min_need_families=max(5 - fresh["possible_families"], 0),
                    fresh_min_need_tasks=max(20 - pool, 0),
                    status="PILOT ONLY" if n else "BLOCKED",
                    repeat_of="AC" if s == "F" and p == "BD" else None,
                )
            )
    return result


def artifacts(data):
    meta = data["meta"]
    rows = decisions(data)
    comparisons = {
        s: {r["pair"]: r["status"] for r in rows if r["series"] == s} for s in "FILK"
    }
    comparisons["K"].update(dict.fromkeys(PAIRS, "BLOCKED"))
    manifest = dict(
        **meta,
        as_of="2026-12-16",
        protocol="1.0.0",
        protocol_commit="bc19f88f2c0ce54c0aa7715884fd10cfb364c969",
        protocol_sha256=sha((HERE / "PROTOCOL.md").read_bytes()),
        request_contract="WKA-01B",
        schema_sha256=sha((HERE / "schema.json").read_bytes()),
        selector_sha256=sha((HERE / "selector.py").read_bytes()),
        v2_sha256=sha((REPORTS / "WKA-01B.sha256").read_bytes()),
        input_schema="document-handoff/0.1.0",
        blind_sessions=3,
        comparisons=comparisons,
        holdout="sealed",
        closed_admission=[],
        real_client_test="not run",
        sealed_candidates=data["sealed"],
        new_banks=0,
        blind_candidates=meta["tasks"]
        + sum(s["tasks"] for s in data["sealed"].values()),
        source_versions=meta["documents"]
        + sum(s["candidates"] for s in data["sealed"].values()),
    )
    attacks = statistics(data["attacks"])
    ablations = []
    for key, a in sorted(data["selection"].items()):
        s, method = key.split("/")
        ablations.append(
            dict(
                series=s,
                variant=method,
                **a,
                seconds=round(data["times"][s + "/dev/" + method], 6),
            )
        )
    return {
        HERE
        / "manifest.json": (
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
        ).encode(),
        HERE / "feasibility.csv": forecast(),
        HERE / "selection.csv": csv_bytes(ablations),
        HERE / "diagnostics.csv": csv_bytes(attacks),
        HERE
        / "frequencies.csv": csv_bytes(
            data["frequency"],
            "series part mode field bucket supported refuted insufficient",
        ),
        REPORTS
        / "WKA-01C.csv": csv_bytes(
            rows,
            "series part pair status repeat_of gate gate_families gate_tasks documents families tasks unique_direct compatible informative identical left right both lost gained value context boundary alternative left_bytes right_bytes saved20",
        ),
        REPORTS
        / "WKA-01C-v2-errata.csv": csv_bytes(
            data["v2"]["errata"],
            "release series part metric pair published recomputed denominator reason verification",
        ),
    }


def checksums():
    paths = [p for p in HERE.iterdir() if p.is_file()]
    paths += [p for p in REPORTS.glob("WKA-01C*") if p.suffix != ".sha256"]
    lines = []
    for path in sorted(paths, key=lambda p: p.as_posix()):
        raw = path.read_bytes()
        if path.name == "WKA-01C-plan.md":
            raw = raw.replace(b"\r\n", b"\n")
        lines.append(f"{sha(raw)}  {path.relative_to(EXP).as_posix()}\n")
    return "".join(lines).encode()


if __name__ == "__main__":
    data = get(HERE / "aggregate.json")
    for path, payload in artifacts(data).items():
        if path.exists():
            check(path.read_bytes() == payload, "existing output differs " + path.name)
        else:
            with path.open("xb") as f:
                f.write(payload)
