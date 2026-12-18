"""Read sealed technical evidence. No annotation comparisons until the run has stopped."""

from collections import Counter, defaultdict
import sys

from guard import HERE, VAULT, check, dump, load, read, secure, sha, offline, live, save
from blind import (
    REGISTRY,
    RUN,
    MODEL,
    STOP_AT,
    CLI,
    WINDOW,
    SCHEMA,
    CALLS,
    frozen,
    call_name,
    packet,
    parse,
    get_packet,
    synthetic,
    inventory,
)
from inputs import bind_queue, fetch, question
from semantics import canonical
from review_rules import classification_gate
from review import refs

RECEIPT = HERE / "launch.json"
FIELDS = tuple(k for k in SCHEMA["$defs"]["annotation"]["properties"] if k != "index")


def verify(count):
    stamp, items = inventory()
    reg = read(secure(REGISTRY))
    check(
        reg["code"] == frozen()
        and reg["stamp"] == stamp
        and reg["cli"] == CLI
        and reg["quota_stop"] == STOP_AT
        and reg["window"] == WINDOW
        and reg["calls"] == CALLS,
        "registration",
    )
    marker, private = read(RUN / "canary.json")
    sessions = set()
    records = []
    for i in range(-2, count):
        name = call_name(i)
        accepted = read(secure(RUN / "accepted" / name))
        proof = secure(RUN / "locks" / name).read_bytes()
        check(accepted["lock"] == sha(proof), "acceptance binding")
        seal = load(proof)
        answer = secure(RUN / "answers" / name).read_bytes()
        log = secure(RUN / "logs" / name).read_bytes()
        check(
            seal["log"] == sha(log) and seal["answer"] == sha(answer),
            "tampered journal",
        )
        event = load(log)
        raw, credit = (
            (synthetic(marker, i == -1), "") if i < 0 else get_packet(i, items[i])
        )
        prompt = (HERE / "prompt.txt").read_text("utf8")
        if credit:
            prompt += "\nАтрибуция материала, только для сведения. " + credit
        reserve = read(secure(RUN / "reserve" / name))
        check(
            reserve["raw"] == event["echo"] == event["request_sha"] == sha(raw)
            and event["answer_sha"] == sha(answer)
            and event["prompt_sha"] == sha(prompt.encode())
            and event["schema_sha"] == sha(dump(SCHEMA)),
            "input bytes",
        )
        check(
            event["sent"]
            and event["completed"]
            and event["status"] == "ok"
            and not event["errors"]
            and event["model"] == MODEL
            and event["effort"] == "low"
            and event["cli"] == CLI
            and event["events"]["turn/started"]
            == event["events"]["turn/completed"]
            == event["messages"]
            == 1
            and event["session_sha"] not in sessions
            and event["quota"] < STOP_AT,
            "session",
        )
        cfg = event["config"]
        check(
            cfg["auth"] == "chatgpt"
            and cfg["mode"] == "disabled"
            and cfg["provider"] == "openai"
            and not any(
                cfg[k]
                for k in "tools network local_host standalone enabled unlisted environment configured_mcp unexpected_mcp".split()
            )
            and all(
                t in ("userMessage", "reasoning", "agentMessage")
                for a, t in event["items"]
            )
            and private.encode() not in answer
            and (i == -2 or marker.encode() not in answer),
            "isolation",
        )
        usage = event["usage"]
        check(
            usage["totalTokens"]
            == usage["inputTokens"] + usage["outputTokens"]
            < event["window"]
            and usage["cachedInputTokens"] <= usage["inputTokens"],
            "usage",
        )
        sessions.add(event["session_sha"])
        if i < 0:
            row = parse(answer, packet(raw))[0]
            check(
                row["value"] == "12"
                and row["outcome"] == "supported"
                and row["focus"] == 1
                and set(row["refs"]) == {0, 1},
                "probe response",
            )
        records.append((event, answer))
    return items, records


def costs(records):
    rows = [e for e, _ in records]
    return dict(
        calls=len(rows),
        input=sum(e["usage"]["inputTokens"] for e in rows),
        cached=sum(e["usage"]["cachedInputTokens"] for e in rows),
        output=sum(e["usage"]["outputTokens"] for e in rows),
        total=sum(e["usage"]["totalTokens"] for e in rows),
        elapsed=round(sum(e["elapsed"] for e in rows), 3),
        warnings=sum(e["events"].get("warning", 0) for e in rows),
    )


def receipt():
    """Fixed technical milestone, independent of how long the worker has since run."""
    items, logs = verify(4)
    check(
        all(
            row["side"] == ("x" if i % 2 == 0 else "y")
            for i, row in enumerate(items[:4])
        )
        and all(items[i]["keys"] == items[i + 1]["keys"][::-1] for i in (0, 2)),
        "pairing",
    )
    return dict(
        started=read(REGISTRY)["created"],
        until=logs[-1][0]["ended"],
        planned=CALLS,
        probes=costs(logs[:2]),
        dev=costs(logs[2:]),
        pairs=2,
        questions=sum(row["n"] for row in items[:4:2]),
        model=MODEL,
        effort="low",
        client=CLI,
        quota_stop=STOP_AT,
        quota_start=logs[0][0]["quota"],
        actual_window=logs[0][0]["window"],
        comparison="pending",
        admission="PILOT ONLY",
    )


def compare(doc, job, q, x, y):
    changed = [k for k in FIELDS if x[k] != y[k]]
    errors = []
    values = []
    for side, a in (("x", x), ("y", y)):
        try:
            v = canonical(doc, a, q)
            paths = [
                set(refs(job)),
                *[set(z["refs"]) for z in job.get("alternatives", [])],
            ]
            if a["reason"] == "absent":
                check(job.get("absence"), "absence review")
            else:
                check(any(p <= set(a["refs"]) for p in paths), "new path review")
            # Equality of independently sufficient paths is allowed. Keep exact spans in raw data.
            v.pop("evidence")
            values.append(v)
        except (ValueError, OverflowError) as exc:
            errors.append([side, str(exc)])
    return dict(
        outcome=x["outcome"] == y["outcome"],
        changed=changed,
        raw=not changed,
        errors=errors,
        normalized=not errors and values[0] == values[1],
    )


def assess():
    check((RUN / "end.json").exists(), "no comparison during active collection")
    count = len(list((RUN / "accepted").glob("[0-9][0-9][0-9].json")))
    items, logs = verify(count)
    data = fetch()
    check(items == bind_queue(data["docs"]), "input pairing")
    batches = defaultdict(list)
    annotations = defaultdict(dict)
    for i, order in enumerate(items):
        if order["side"] == "x":
            batches[(order["arm"], order["series"])].extend(order["keys"])
        if i >= count:
            continue
        raw, _ = get_packet(i, order)
        rows = parse(logs[i + 2][1], packet(raw))
        for key, a in zip(order["keys"], rows, strict=True):
            annotations[(order["arm"], key)][order["side"]] = a
    summary = []
    details = []
    for (arm, s), keys in batches.items():
        counts = Counter()
        differences = Counter()
        side_rows = defaultdict(list)
        for k in keys:
            d, j = data["jobs"][k]
            q = question(j["requirement"], arm)
            sides = annotations[(arm, k)]
            for a, v in sides.items():
                side_rows[a].append(dict(requirement=q, outcome=v["outcome"]))
            if set(sides) != {"x", "y"}:
                continue
            r = compare(d["doc"], j, q, sides["x"], sides["y"])
            details.append(dict(arm=arm, task=k, **r))
            counts.update(
                dict(
                    paired=1,
                    outcome=r["outcome"],
                    raw=r["raw"],
                    normalized=r["normalized"],
                    unresolved=bool(r["errors"] or not r["normalized"]),
                )
            )
            differences.update(r["changed"])
        gates = {a: classification_gate(v)["status"] for a, v in side_rows.items()}
        summary.append(
            dict(
                arm=arm,
                series=s,
                planned=len(keys),
                paired=counts["paired"],
                unpaired=len(keys) - counts["paired"],
                outcome=counts["outcome"],
                raw=counts["raw"],
                normalized=counts["normalized"],
                field_mismatches=dict(differences),
                category_review=sorted(k for k, v in differences.items() if v >= 2),
                review=counts["unresolved"],
                classification=gates,
                adjudication="pending",
            )
        )
    if not (VAULT / "paired.json").exists():
        save(VAULT / "paired.json", details)
    check(read(secure(VAULT / "paired.json")) == details, "paired review mismatch")
    live()
    return dict(
        summary=summary,
        accepted=costs(logs),
        status="PILOT ONLY",
        end=read(RUN / "end.json")["reason"],
    )


if __name__ == "__main__":
    sys.addaudithook(offline)
    check(
        sys.argv[1:] in ([], ["--issue"], ["--assess"]),
        "usage: review_blind.py [--issue|--assess]",
    )
    if sys.argv[1:] == ["--assess"]:
        print(dump(assess()).decode())
    else:
        result = receipt()
        if sys.argv[1:]:
            save(RECEIPT, result)
        check(read(RECEIPT) == result, "milestone drift")
        print(dump(result).decode())
