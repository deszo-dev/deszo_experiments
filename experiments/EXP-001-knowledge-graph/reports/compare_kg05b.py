"""Cross-check recorded KG-05B/D pairs and reproduce per-trial tables. Run as a module."""

from collections import Counter
import json
from fixtures import scaling
from fixtures.generate import ROOT
from harness import kg05_review as audit, kg05b_review as review
from harness.check import require

FLAT = "exp001-kg05b-52bf53026efb"
BRANCH = "exp001-kg05b-2d5289b9fc47"
CONFIRM = "exp001-kg05b-f4d2a6ed4da4"


def read(name):
    folder = ROOT / "runs" / name
    require(
        (folder / "SHA256SUMS").read_text(encoding="ascii") == audit.checksums(folder),
        "artifact checksums",
    )
    return (
        json.loads((folder / "run.json").read_bytes()),
        json.loads((folder / "answers.json").read_bytes()),
    )


def compare_answers(flat, branch):
    attempts = {
        r["subject"]: r["id"]
        for k, _, rows in scaling.chunks(10000, True)
        if k
        for r in rows["attempts"]
    }
    require(len(attempts) == 40 and set(flat) == set(branch), "paired subjects")
    changes = Counter()
    for key, v in branch.items():
        original = flat[key]
        if v["subject"] in attempts and v["status"] in ("MISSING", "STALE"):
            expected = dict(
                original,
                dispatch="HOLD_A",
                reason="REUSE_ATTEMPT",
                parts=[
                    dict(
                        action="HOLD",
                        attempt=attempts[v["subject"]],
                        part="A",
                        reason="REUSE_ATTEMPT",
                    )
                ],
            )
            expected["id"] = audit.sha(
                audit.encode({k: v for k, v in expected.items() if k != "id"})
            )
            require(v == expected and original["dispatch"] == "SEND_A", "search reuse")
            changes[v["status"]] += 1
        else:
            require(v == original, "unexpected difference")
    return changes


def trial_rows(m):
    for c in (1, 4, 8):
        points = []
        for a in review.PG:
            group = [m["arms"][f"{a}-w1-c{c}-t{t}"] for t in (1, 2, 3)]
            points.append([v["spec_sha256"] for v in group])
            summaries = [v["summary"] for v in group]

            def triple(numbers, digits):
                return " / ".join(f"{x:.{digits}f}".replace(".", ",") for x in numbers)

            fields = [str(c), a]
            for p in ("p50", "p95", "p99"):
                fields.append(triple([s["wave_us"][p] / 1000 for s in summaries], 2))
            fields.append(
                triple([s["widths"][str(c)]["companies_per_s"] for s in summaries], 1)
            )
            print("| " + " | ".join(fields) + " |")
        require(points[0] == points[1] and len(set(points[0])) == 3, "unpaired trials")


def main():
    flat, a = read(FLAT)
    branch, b = read(BRANCH)
    confirm, d = read(CONFIRM)
    require(flat["sources"] == branch["sources"] == confirm["sources"], "source drift")
    require(b == d and branch["fixture"] == confirm["fixture"], "branch replay")
    print("Changed decisions", dict(compare_answers(a, b)))
    counts = Counter()
    for v in confirm["arms"].values():
        for s in v["schedule"]:
            counts[s["kind"]] += s["width"]
    print("Company requests", dict(counts))
    trial_rows(confirm)
    for m in (flat, branch):
        schedules = [v["schedule"] for v in m["arms"].values()]
        require(all(s == schedules[0] for s in schedules), "unpaired screen")
        for a, v in m["arms"].items():
            w = v["summary"]["widths"]
            print(
                m["series"],
                a,
                [(int(k), w[k]["median_us"]) for k in sorted(w, key=int)],
            )


if __name__ == "__main__":
    main()
