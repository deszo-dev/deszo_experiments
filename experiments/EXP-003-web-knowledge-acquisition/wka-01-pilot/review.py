"""Private, post-seal review. Hide mode and file IDs during adjudication."""

import argparse
import sys
from collections import defaultdict

from common import check, read, save, sha, dump, RELEASE
from evaluate import adjudicate
from offline import EVAL, SEAL, QUEUE, DECISIONS, deny_network

NOTES = EVAL / "notes.json"


def blinded(queue):
    by_task = defaultdict(list)
    for label, item in queue.items():
        by_task[item["gold"]["id"]].append((label, item))
    # Unrelated to submission order. A and C can be inspected side by side.
    return {
        str(n): sorted(items, key=lambda pair: sha(dump([pair[1]["answer"], pair[0]])))
        for n, (_, items) in enumerate(sorted(by_task.items()), 1)
    }


def show(rows, numbers, long):
    for number in numbers:
        items = rows[number]
        item = items[0][1]
        j = item["gold"]
        truth = j["assertion"] or {}
        print(
            number,
            j["series"],
            item["question"],
            "|",
            j["outcome"],
            *(truth.get(k) or "-" for k in ("value", "unit", "modality", "time")),
            j.get("missing") or "",
        )
        if long:
            print("Оригинальные опоры", *[e["quote"] for e in j["evidence"]], sep="\n")
        for i, (_, v) in enumerate(items):
            a = v["answer"]
            print(
                f"{number}{'xy'[i]}",
                ",".join(v["raw"]) or "=",
                a["decision"],
                " | ".join(
                    a[k]
                    for k in (
                        "role",
                        "relation",
                        "value",
                        "unit",
                        "scale",
                        "scope",
                        "modality",
                        "time",
                    )
                ),
            )
            if "subject" in v["raw"]:
                print(
                    "Упоминание",
                    item["subject"],
                    a["subject"],
                    a["mention"],
                    a["identity"],
                )
            if long or a["decision"] != "supported":
                print(" ".join(a[k] for k in ("reason", "gap", "conflict", "limits")))
            if long:
                for p, (e, h) in enumerate(zip(a["evidence"], v["hits"], strict=True)):
                    print(p, h["match"], e["quote"])


def decisions_for(rows, notes):
    result = {}
    for number, items in rows.items():
        for i, (label, item) in enumerate(items):
            code = number + "xy"[i]
            note = notes[code]
            vote = dict(
                raw=item["raw"],
                errors=note["errors"],
                reason=note["reason"],
                alternative=note.get("alternative", []),
                answer=sha(dump(item["answer"])),
                defect=note.get("defect", ""),
            )
            adjudicate(item["raw"], vote, item["answer"], item["hits"], item["gold"])
            result[label] = vote
    check(len(notes) == len(result), "unmatched vote")
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("numbers", nargs="*")
    parser.add_argument("--detail", action="store_true")
    parser.add_argument("--document", action="store_true")
    parser.add_argument("--bind", action="store_true")
    args = parser.parse_args()
    sys.addaudithook(deny_network)
    check(SEAL.exists() and QUEUE.exists(), "sealed run required")
    rows = blinded(read(QUEUE))
    if args.bind:
        votes = decisions_for(rows, read(NOTES))
        if DECISIONS.exists():
            check(votes == read(DECISIONS), "decisions changed")
        else:
            save(DECISIONS, votes)
        print(len(votes), "reviewed responses")
    elif args.document:
        check(args.numbers, "choose review cases")
        versions = {rows[k][0][1]["source"] for k in args.numbers}
        for d in read(RELEASE / "evaluator/records.json"):
            if (
                d["id"] in versions
                and d["split"] == "dev"
                and d["series"] in ("F", "I")
            ):
                print([i for i in args.numbers if rows[i][0][1]["source"] == d["id"]])
                print(d["doc"]["source"]["attribution"])
                print(d["doc"]["representation"]["text"])
    else:
        show(rows, args.numbers or rows.keys(), args.detail)


if __name__ == "__main__":
    main()
