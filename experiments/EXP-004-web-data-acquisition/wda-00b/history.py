"""H uses only the public WDA-00A projection. Never reinterpret eligible as an online feature."""

import csv
import io

from core import CASES, REPORT, ROOT, A, check_freeze, jsonl, read, require, rows, write


def reconstruct():
    log = rows(A / "receipts.jsonl")
    prior = {
        x["run_id"]: x
        for x in csv.DictReader(io.StringIO(read(REPORT / "WDA-00A.csv")))
        if x["system"] in ("S1", "S2")
    }
    late = rows(A / "late-links.jsonl")
    old = rows(A / "cases.jsonl")
    for q in old[:5]:
        require(CASES[q["id"]]["query"] == q["query"], "different question")
    result = []
    for system in ("S1", "S2"):
        sample = []
        for case in list(CASES)[:5]:
            key = f"{case}-1-{system}"
            ops = [
                x
                for x in log
                if x.get("run_id") == key and x["kind"] == "operation" and x["action"] == "search"
            ]
            require(len(ops) == 1 and ops[0]["done"] and not ops[0].get("error"), "historical search")
            op = ops[0]
            require(op["queries"] == [CASES[case]["query"]], "historical query")
            candidates = {}
            missing = []
            for pos, x in enumerate(op["results"], 1):
                link = x["link"]
                if not link or x.get("error"):
                    missing.append(pos)
                    continue
                obj = candidates.setdefault(
                    link["id"],
                    dict(id=link["id"], eligible=link["eligible"], unique=len(candidates) + 1, positions=[]),
                )
                obj["positions"].append(pos)
            picked = list(candidates.values())[:3]
            approved = [x for x in candidates.values() if x["eligible"]][:3]
            actual = {
                (r["source_id"], o["position"])
                for r in log
                if r["kind"] == "selection"
                for o in r["origins"]
                if o["run_id"] == key and o["operation_id"] == op["operation_id"]
            }
            require({(x["id"], x["positions"][0]) for x in picked} == actual, "historical order")
            docs = {d["source_id"]: d for d in log if d["kind"] == "document"}
            eligible = [x["id"] for x in picked if x["eligible"]]
            wins = [
                sid
                for sid in eligible
                if docs[sid]["status"] == "ok"
                and docs[sid]["verdicts"].get(case, {}).get("relevant")
                and docs[sid].get("context_review", {}).get("sufficient")
            ]
            expected = prior[key]
            require(
                (len(picked), len(eligible), len(wins), int(bool(wins)))
                == tuple(
                    int(expected[k]) for k in ("selected_event", "eligible", "versions_event", "closed")
                ),
                "historical score",
            )
            deeper = []
            for row in late:
                for o in row["origins"]:
                    if o["run_id"] == key:
                        item = candidates[row["source_id"]]
                        require(o["position"] in item["positions"], "late position")
                        deeper.append([o["position"], item["unique"], item["id"]])
            sample.append(
                dict(
                    run_id=key,
                    case_id=case,
                    system=system,
                    positions=len(op["results"]),
                    missing=missing,
                    unique=list(candidates.values()),
                    picks=[x["id"] for x in picked],
                    allowed=eligible,
                    good=wins,
                    closed=int(bool(wins)),
                    diagnostic=[x["id"] for x in approved],
                    unobserved=[x["id"] for x in approved if x["id"] not in eligible],
                    late=sorted(deeper),
                )
            )
        require(sum(x["closed"] for x in sample) == 2, "baseline ≠ 2/5")
        result += sample
    return result


if __name__ == "__main__":
    check_freeze()
    write(ROOT / "history.jsonl", jsonl(reconstruct()))
