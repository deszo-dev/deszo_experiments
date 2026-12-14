"""Read-only check of every recorded IAM-01 project, including development attempts."""

import json
from verify import ROOT, secure, verify


def audit():
    inputs = [
        ROOT / "iam-01" / name
        for name in ("selection.txt", "supplements.txt", "reserve/selection.txt")
    ]
    selected = [run for p in inputs for run in p.read_text(encoding="utf8").split()]
    secure(len(selected) == len(set(selected)), "duplicate reference")
    archive = {p.name: p for p in (ROOT / "runs").glob("iam01-*") if p.is_dir()}
    secure(set(selected) <= set(archive), "missing run")
    ranges = []
    for run, path in sorted(archive.items()):
        secure(
            {f.name for f in path.iterdir()} == {"manifest.json", "cases.json"},
            run + " unexpected data",
        )
        m, rows, drift = verify(run, strict=run in selected)
        secure(
            all(r["verdict"] == "BLOCKED" for r in rows)
            if m["status"] == "BLOCKED"
            else bool(rows),
            run + " partial deployment",
        )
        ranges.append((m["started_utc"], m["finished_utc"], run))
        print(
            run,
            "selected" if run in selected else "diagnostic",
            m["status"],
            "input differences",
            len(drift),
        )
    ranges.sort()
    for before, after in zip(ranges, ranges[1:]):
        secure(before[1] <= after[0], "overlap " + before[2] + " and " + after[2])
    print(
        json.dumps(
            {
                "selected": len(selected),
                "diagnostic": len(archive) - len(selected),
                "total": len(archive),
                "cleanup": "verified",
            }
        )
    )


if __name__ == "__main__":
    audit()
