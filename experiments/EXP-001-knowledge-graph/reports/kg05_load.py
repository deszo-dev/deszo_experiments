"""Summarise complete or interrupted streaming loads without treating a prefix as a pass."""

import argparse
import json
from pathlib import Path
from statistics import median
from harness import kg05_review as audit, kg05b_review as grouped
from harness.check import require


def verify_prefix(fixture, rows):
    parts = fixture["parts"]
    require(0 < len(rows) <= len(parts), "invalid prefix length")
    for i, row in enumerate(rows):
        require(
            row["event"] == "chunk"
            and row["sequence"] == i
            and row["write_us"] > 0
            and all(row[k] == parts[i][k] for k in ("k", "last", "sha256", "bytes")),
            "chunk binding",
        )
    return sum(p["assertions"] for p in parts[: len(rows)])


def describe(folder, engine):
    require(
        (folder / "SHA256SUMS").read_text("ascii") == audit.checksums(folder),
        "artifact checksums",
    )
    m = json.loads((folder / "run.json").read_bytes())
    audit.verify_sources(m)
    fixture = m["fixture"]
    if engine in m["engines"]:
        events = m["engines"][engine]["load"]
        grouped.validate_load(engine, fixture, events)
        rows = events[:-1]
        status = "LOADED"
    else:
        require(
            m["status"] == "FAILED" and m.get("error") and not m["arms"],
            "unrecorded failure",
        )
        rows = audit.read_lines(folder / (engine + "-load.jsonl"))
        status = "INCOMPLETE"
    facts = verify_prefix(fixture, rows)
    print(
        m["run"],
        m["status"],
        engine,
        status,
        facts,
        "of",
        fixture["assertions"],
        "acknowledged assertions",
    )
    print(
        len(rows),
        "of",
        len(fixture["parts"]),
        "chunks, peak worker bytes",
        max(r["usage"]["peak_bytes"] for r in rows),
    )
    for off in range(0, len(rows), 40):
        block = rows[off : off + 40]
        times = [r["write_us"] / 1e6 for r in block]
        print(
            f"{off+1}..{off+len(block)}: median {median(times):.3f} s, total {sum(times):.3f} s"
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--engine", choices=tuple(grouped.ENGINES), default="B1-C")
    args = parser.parse_args()
    describe(args.folder, args.engine)
