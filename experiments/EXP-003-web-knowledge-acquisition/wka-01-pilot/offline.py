"""Post-seal auditor. Never starts a client or calls an extraction API."""

import argparse
from collections import Counter, defaultdict
from datetime import datetime
import sys
from time import monotonic

from common import (
    VAULT,
    RELEASE,
    check,
    dump,
    load,
    read,
    packet,
    save,
    sha,
    utc,
    CLASSES,
)
from evaluate import compare, adjudicate, outcome, representation
from run import SEAL, registration, inventory, technical
from schedule import build, approved, request_for
from summary import (
    RECEIPT,
    CSV,
    PAIRS,
    VIEWS,
    cohorts,
    recalculate,
    metrics_csv,
    pairs_csv,
)

EVAL = VAULT / "review"
QUEUE = EVAL / "queue.json"
DECISIONS = EVAL / "decisions.json"
DETAIL = EVAL / "scores.json"


def deny_network(event, args):
    if event.startswith(("socket.", "subprocess.", "os.system")):
        raise PermissionError("offline evaluation")


def audit():
    seal = read(SEAL)
    frozen = registration()
    plan, allowed = approved()
    check(inventory(plan, allowed) == seal["inventory"], "seal mismatch")
    check(plan == build(), "regenerated schedule")
    docs = {
        d["id"]: d
        for d in read(RELEASE / "evaluator/records.json")
        if d["split"] == "dev" and d["series"] in ("F", "I")
    }
    seen = set()
    cases = {}
    groups = []
    for idx, g in enumerate(plan, 1):
        d = docs[g["calls"]["A"][0]["version"]]
        doc = d["doc"]
        jobs = {j["id"]: j for j in d["jobs"] if j["series"] in ("F", "I")}
        check(
            g["source_version"] == doc["version_id"]
            and g["representation"] == doc["representation"]["id"]
            and g["sha"] == doc["representation"]["sha256"]
            and g["family"] == d["family"],
            "wrong source",
        )
        group = dict(
            series=g["series"],
            number=idx,
            family=g["family"],
            order=g["order"],
            tasks=g["tasks"],
            modes={},
        )
        for m, slots in g["calls"].items():
            answers = {}
            logs = []
            extras = 0
            for j in slots:
                raw = request_for(j, allowed)
                req = packet(raw)
                history, response, hits = technical(g, j, allowed)
                logs.extend(history)
                if response:
                    extras += len(response["extras"])
                text = representation(req)
                check(
                    text == doc["representation"]["text"].encode(),
                    "unavailable representation",
                )
                for i, t in enumerate(req["tasks"]):
                    tid = t["id"]
                    check(tid not in answers and tid in jobs, "unexpected task")
                    gold = jobs[tid]
                    # Full displayed A/C blocks, never selected or a B/D projection.
                    for p in gold["evidence"]:
                        b = int(p["block"][1:])
                        x, y = p["range"]
                        lo, hi = p["context"]
                        check(
                            req["blocks"][b]["text"].encode() == text[lo:hi]
                            and doc["blocks"][b]["range"] == [lo, hi]
                            and lo <= x < y <= hi
                            and p["quote"].encode() == text[x:y]
                            and sha(text[x:y]) == p["sha256"],
                            "missing proof",
                        )
                    a = response["answers"][i] if response else None
                    h = hits.get(tid, [])
                    errors = compare(a, gold, h, req) if a else ["technical"]
                    label = f"{idx:02d}.{g['tasks'].index(tid) + 1}.{m}"
                    answers[tid] = dict(
                        label=label,
                        answer=a,
                        hits=h,
                        gold=gold,
                        raw=errors,
                        sent=any(r["sent"] for r in history),
                        completed=any(r["completed"] for r in history),
                        source_version=g["source_version"],
                        representation=g["representation"],
                        call=j["name"],
                        attempt=len(history),
                        version=req["version"],
                    )
                    if a and (g["series"] != "F" or errors):
                        cases[label] = dict(
                            question=t["requirement"],
                            subject=req["subject"],
                            gold=gold,
                            answer=a,
                            hits=h,
                            raw=errors,
                            source=req["version"],
                        )
                    seen.add(tid)
            check(list(answers) == g["tasks"], "wrong task order")
            group["modes"][m] = dict(answers=answers, logs=logs, extras=extras)
        groups.append(group)
    check(len(seen) == 297, "coverage")
    return frozen, seal, groups, cases


def review(groups, cases, decisions):
    check(set(cases) == set(decisions), "incomplete review")
    details = {}
    for group in groups:
        for data in group["modes"].values():
            for item in data["answers"].values():
                key = item["label"]
                final = adjudicate(
                    item["raw"],
                    decisions.get(key),
                    item["answer"],
                    item["hits"],
                    item["gold"],
                )
                item["score"] = outcome(item["answer"], item["gold"], final)
                details[key] = dict(
                    assessment=item["score"],
                    initial=item["raw"],
                    review=decisions.get(key),
                    coordinates=item["hits"],
                    version=item["version"],
                    representation=item["representation"],
                    source_version=item["source_version"],
                    call=item["call"],
                    attempt=item["attempt"],
                    task=item["gold"]["id"],
                )
    return details


def counts(data):
    rows = list(data["answers"].values())
    scores = [i["score"] for i in rows]
    logs = data["logs"]
    sent = [r for r in logs if r["sent"]]
    measured = [r["usage"] for r in sent if r["usage"]]
    return dict(
        planned_calls=len({row["call"] for row in rows}),
        calls=len(sent),
        attempts=len(logs),
        sent=sum(i["sent"] for i in rows),
        completed=sum(i["completed"] for i in rows),
        valid=sum(bool(i["answer"]) for i in rows),
        available=len(rows),
        correct=sum(r["proved"] for r in scores),
        direct=sum(bool(r["truth"]) for r in scores),
        meaningful=sum(bool(r["truth"]) and r["semantic"] for r in scores),
        supported_proved=sum(bool(r["truth"]) and r["proved"] for r in scores),
        extras=data["extras"],
        missing_usage=len(sent) - len(measured),
        input=sum(u["inputTokens"] for u in measured),
        cached=sum(u["cachedInputTokens"] for u in measured),
        output=sum(u["outputTokens"] for u in measured),
        tokens=sum(u["totalTokens"] for u in measured),
        turn_ms=sum(round(r["seconds"] * 1000) for r in logs),
        process_ms=sum(round(r["elapsed"] * 1000) for r in logs),
    )


def transitions(group):
    won = lost = unsafe = 0
    if "C" in group["modes"]:
        for tid in group["tasks"]:
            a, c = (group["modes"][m]["answers"][tid]["score"] for m in "AC")
            won += int(c["proved"] and not a["proved"])
            lost += int(a["proved"] and not c["proved"])
            unsafe += int(
                c["expected"] != "supported"
                and c["prediction"] == "supported"
                and a["prediction"] != "supported"
            )
    return won, lost, unsafe


def group_counts(group, aliases):
    family = aliases.setdefault(group["family"], len(aliases) + 1)
    row = dict(
        series=group["series"],
        pair=group["number"],
        family=family,
        order=group["order"],
        n=len(group["tasks"]),
    )
    for m, d in group["modes"].items():
        row[m] = counts(d)
    row["complete"] = all(row[m]["valid"] == row["n"] for m in group["modes"])
    row["won"], row["lost"], _ = transitions(group)
    return row


def facts(scores, view):
    truth = {s["truth"] for s in scores if s["truth"]}
    found = [s["found"] for s in scores if s["found"]]
    hits = {s["truth"] for s in scores if s["truth"] and s[view]}
    check(hits <= set(found), "false match")
    return dict(
        tp=len(hits),
        fp=len(set(found) - hits),
        fn=len(truth - hits),
        duplicates=len(found) - len(set(found)),
        direct=sum(bool(s["truth"]) for s in scores),
    ), hits


def family_counts(groups, modes):
    result = dict(
        n=sum(len(g["tasks"]) for g in groups), won=0, lost=0, new_false_support=0
    )
    for g in groups:
        won, lost, unsafe = transitions(g)
        result["won"] += won
        result["lost"] += lost
        result["new_false_support"] += unsafe
    for m in modes:
        result[m] = {}
    for view in VIEWS:
        hits = {}
        for m in modes:
            rows = [
                item["score"]
                for g in groups
                for item in g["modes"][m]["answers"].values()
            ]
            result[m][view], hits[m] = facts(rows, view)
        if "C" in modes:
            a, c = hits["A"], hits["C"]
            result[view] = dict(won=len(c - a), lost=len(a - c), common=len(a & c))
    return result


def cohort(groups, modes):
    buckets = defaultdict(list)
    for g in groups:
        buckets[g["family"]].append(g)
    result = dict(families=[family_counts(f, modes) for f in buckets.values()])
    for m in modes:
        rows = [i for g in groups for i in g["modes"][m]["answers"].values()]
        scores = [i["score"] for i in rows]
        for view in VIEWS:
            all_counts, _ = facts(scores, view)
            check(
                all(
                    sum(fam[m][view][k] for fam in result["families"]) == v
                    for k, v in all_counts.items()
                ),
                "cross-family duplicate",
            )
        result[m] = dict(
            confusion={
                k: Counter(s["prediction"] for s in scores if s["expected"] == k)
                for k in CLASSES
            },
            errors=Counter(e for s in scores for e in s["errors"]),
            initial_errors=Counter(e for i in rows for e in i["raw"]),
            attempts=Counter(
                r["status"] for g in groups for r in g["modes"][m]["logs"]
            ),
            matches=Counter(h["match"] for i in rows for h in i["hits"]),
            reviewed=sum(
                i["answer"] is not None
                and (i["gold"]["series"] == "I" or bool(i["raw"]))
                for i in rows
            ),
            changed=sum(set(i["score"]["errors"]) != set(i["raw"]) for i in rows),
        )
    return result


def receipt(groups, frozen, seal):
    aliases = {}
    anon = [group_counts(g, aliases) for g in groups]
    logs = [r for g in groups for d in g["modes"].values() for r in d["logs"]]
    starts = [datetime.fromisoformat(r["started"]) for r in logs]
    ends = [datetime.fromisoformat(r["ended"]) for r in logs]
    elapsed = round((max(ends) - min(starts)).total_seconds(), 3) if logs else None
    data = dict(
        protocol=frozen["revision"],
        wall_seconds=elapsed,
        groups=anon,
        cohorts={},
        statuses=Counter(r["status"] for r in logs),
        unattempted=seal["missing"],
        sent=sum(r["sent"] for r in logs),
        sessions=len({r["session_sha"] for r in logs if r["sent"]}),
        events=Counter(
            t for r in logs for action, t in r["items"] if action == "item/completed"
        ),
        windows=sorted({r["window"] for r in logs if r.get("window")}),
        warnings=sum(r["events"].get("warning", 0) for r in logs),
        retries=sum(r.get("attempt", 1) > 1 for r in logs),
        technical=dict(
            preflight_quota_error=sum(
                "account/rateLimits/read: -32603" in r.get("errors", []) for r in logs
            ),
            preflight_only=sum(not r["sent"] for r in logs),
            reconnect_attempts=sum("reconnect" in r.get("errors", []) for r in logs),
            reconnect_events=sum(r.get("errors", []).count("reconnect") for r in logs),
            failed_elapsed_ms=sum(
                round(r["elapsed"] * 1000) for r in logs if r["status"] != "ok"
            ),
            authenticated_turns=sum(
                r["sent"] and r.get("config", {}).get("auth") == "chatgpt" for r in logs
            ),
            verified_echoes=sum(
                r["sent"] and r.get("echo") == r.get("request_sha") for r in logs
            ),
        ),
    )
    for s, scope, rows, modes in cohorts(anon):
        data["cohorts"][s + "_" + scope] = cohort(
            [groups[g["pair"] - 1] for g in rows], modes
        )
    return data


def stored(path, payload, write):
    if write and not path.exists():
        save(path, payload)
    check(path.read_bytes() == payload, "replay drift in " + path.name)


def main():
    p = argparse.ArgumentParser()
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--queue", action="store_true")
    mode.add_argument("--export", action="store_true")
    args = p.parse_args()
    sys.addaudithook(deny_network)
    start = monotonic()
    frozen, seal, groups, cases = audit()
    print(
        "attempts",
        len(seal["inventory"]["attempts"]),
        "review",
        len(cases),
        "initial",
        Counter(e for row in cases.values() for e in row["raw"]),
    )
    stored(QUEUE, dump(cases) + b"\n", args.queue)
    if args.queue:
        print("queue ready", utc(), round(monotonic() - start, 3))
        return
    from review import NOTES, blinded, decisions_for

    decisions = load(DECISIONS.read_bytes())
    check(decisions == decisions_for(blinded(cases), read(NOTES)), "vote drift")
    detail = review(groups, cases, decisions)
    stored(DETAIL, dump(detail) + b"\n", args.export)
    data = receipt(groups, frozen, seal)
    metrics = recalculate(data)
    for path, content in [
        (RECEIPT, dump(data) + b"\n"),
        (CSV, metrics_csv(metrics)),
        (PAIRS, pairs_csv(data["groups"])),
    ]:
        stored(path, content, args.export)
    print(
        "Verified sealed attempts, decisions, counts and metrics in",
        round(monotonic() - start, 3),
        "s",
    )


if __name__ == "__main__":
    main()
