"""Post-seal only. Turn restricted decisions into anonymous cases and family totals."""

from collections import Counter, defaultdict
from datetime import datetime
from time import perf_counter_ns
import argparse
import re

import archive
import finish
import launch
import rules
from contract import VAULT, read, check, sha, dump, trusted, parse
from summaries import (
    VARIANTS,
    PAIRS,
    SERIES,
    SCOPES,
    DATASET,
    COST_KEYS,
    COUNTS,
    create_tables,
    select,
    counters,
)

DECISIONS = VAULT / "evaluator" / "decisions.json"
LOCAL_CLOCK = VAULT / "evaluator" / "program-cost.json"
MAPPING = VAULT / "evaluator" / "case-keys.json"


def model_field(answer):
    """Reduce free-form, possibly sensitive text to a fixed list of defect types."""
    if not answer:
        return ""
    text = answer["field"].casefold()
    if not text.strip():
        return ""
    for bucket, pattern in [
        ("identity", r"ident|subject|mention|принадлеж|субъект|компани|юрлиц"),
        ("time", r"time|date|дат[ауые]|врем|период"),
        ("proof", r"evidence|quote|block|proof|range|цитат|опор|доказат"),
        ("scale", r"unit|scale|единиц|масшта"),
        ("value", r"value|значени|числ"),
        ("scope", r"scope|limit|област|огранич"),
        ("gap", r"gap|reason|search|пробел|обоснован"),
        (
            "semantics",
            r"decision|relation|role|modality|polarity|действ|статус|рол[ьи]|модальн",
        ),
    ]:
        if re.search(pattern, text):
            return bucket
    return "other"


def call_cost(records):
    d = archive.costs(records)
    waits = 0
    for a, b in zip(records, records[1:]):
        if a["status"] == "budget":
            continue
        waits += round(
            (
                datetime.fromisoformat(b["started"])
                - datetime.fromisoformat(a["ended"])
            ).total_seconds()
            * 1000
        )
    d["elapsed_ms"] += waits
    return d, waits


def operation_table(logs):
    buckets = defaultdict(list)
    for i, (name, r) in enumerate(logs):
        segment = 1 if i < finish.prior.PREFIX else 2 if i < finish.PREV_LOGS else 3
        buckets[segment, r["kind"]].append(r)
    out = []
    for (seg, kind), rows in buckets.items():
        tasks = defaultdict(list)
        for r in rows:
            tasks[r["index"]].append(r)
        c = archive.costs(rows)
        pauses = sum(call_cost(records)[1] for records in tasks.values())
        c["elapsed_ms"] += pauses
        levels = [r["quota"] for r in rows if "quota" in r]
        out.append(
            dict(
                segment=seg,
                phase=kind,
                **c,
                tokens=c["input"] + c["output"],
                wait_ms=pauses,
                ok=sum(r["status"] == "ok" for r in rows),
                checks_only=sum(not r["sent"] for r in rows),
                start_percent=levels[0] if levels else None,
                end_percent=levels[-1] if levels else None,
                weekly_stop=73 if seg == 1 else 90,
            )
        )
    return out


def timing(row, prediction, scored):
    p = row["packet"]
    if not archive.gate(row):
        return dict.fromkeys(VARIANTS, 0)
    conflict = row["conflict"]

    def measured(fn, *args):
        start = perf_counter_ns()
        data = fn(*args)
        return data, perf_counter_ns() - start

    base, t0 = measured(rules.baseline, p, conflict)
    hard, t1 = measured(rules.program, p, conflict)
    ai, t2 = measured(rules.ai, p, prediction, conflict)
    mixed, t3 = measured(rules.hybrid, p, hard, ai)
    check(
        all(scored[v] == value for v, value in zip(VARIANTS, [base, hard, ai, mixed])),
        "timing decision changed",
    )
    return dict(V0=t0, V1=t1, V2=t2, V3=t1 + t3 + (t2 if scored["routed"] else 0))


def private_rows():
    rows = read(archive.GOLD)
    links = read(archive.LINKS)
    results = {r["id"]: r for r in read(DECISIONS)}
    check(len(results) == len(rows) == len(links) == 609, "references")
    logs = launch.history()
    responses = {}
    per_call = defaultdict(list)
    for name, r in logs:
        per_call[r["index"]].append(r)
        if r["status"] == "ok":
            responses[r["index"]] = (launch.ANS / name).read_bytes()
    seal_hash = sha(launch.SEAL.read_bytes())
    measured = (
        read(LOCAL_CLOCK) if LOCAL_CLOCK.exists() else dict(seal=seal_hash, elapsed={})
    )
    check(measured["seal"] == seal_hash, "timing seal")
    alias = {}
    # Random-looking permutation stable for this exact private seal only.
    ordered = sorted(
        (r["id"] for r in rows if r["series"] in ("F", "I")),
        key=lambda i: sha(dump([seal_hash, i])),
    )
    alias.update({name: f"R{idx:03d}" for idx, name in enumerate(ordered, 1)})
    launch.write_once(trusted(MAPPING), dump(alias))
    enriched = []
    for row in rows:
        key = row["id"]
        score = results[key]
        p = row["packet"]
        idx = links[key].get("dev", links[key].get("controls"))
        assessment = links[key].get("judge")
        verify = parse(responses[idx], p) if idx in responses else None
        judge = parse(responses[assessment], p) if assessment in responses else None
        if key not in measured["elapsed"]:
            measured["elapsed"][key] = timing(row, verify, score)
        decision = {
            v: [
                score[v]["decision"],
                score[v]["closure"],
                score[v]["reason"],
                score[v]["technical"],
            ]
            for v in VARIANTS
        }
        public = dict(
            case=alias.get(key, key),
            series=row["series"],
            truth=score["truth"],
            coverage=score["coverage"],
            gate=row["block"],
            routed=score["routed"],
            pilot=row.get("pilot", score["truth"]),
            raw=row.get("raw", score["truth"]),
            field=model_field(verify),
            model_decision=verify["decision"] if verify else "",
            model_closure=verify["closure"] if verify else "",
            assessor=judge["decision"] if judge else "",
            **{"class": row["cls"]},
            **decision,
        )
        cost, _ = call_cost(per_call[idx])
        enriched.append(
            dict(
                public,
                local=measured["elapsed"][key],
                verification=cost,
                extraction=row.get("extraction", {}),
                share=row.get("n", 1),
                family=row["family"],
                fact=(
                    row["fact"]
                    if p and p["candidate"]["decision"] == "supported"
                    else ""
                ),
                call=row.get("call", row["group"]),
                mode=row["mode"],
                group=row["group"],
                public=public,
            )
        )
    launch.write_once(trusted(LOCAL_CLOCK), dump(measured))
    return enriched, logs


def cluster(rows):
    """One family. Distinct successful direct keys are not exported."""
    d = Counter(n=len(rows), routes=sum(r["routed"] for r in rows))
    hits = defaultdict(set)
    for v in VARIANTS:
        primary = counters(rows, v)
        for k in ("valid", "invalid", "should_open"):
            d[k] = primary[k]
        for k in ("right_accept", "wrong_accept", "missed_research"):
            d[v + "_" + k] = primary[k]
        for r in rows:
            dec, coverage, _, _ = r[v]
            if (
                dec == "accept"
                and r["truth"] == "accept"
                and r["fact"]
                and not r["gate"]
            ):
                hits[v].add(r["fact"])
            if (
                coverage in rules.CLOSED
                and coverage == r["coverage"]
                and r["truth"] == "accept"
            ):
                d[v + "_legal"] += 1
            d[v + "_local_ns"] += r["local"][v]
            if v == "V2" or (v == "V3" and r["routed"]):
                for k in COST_KEYS:
                    d[v + "_" + k] += r["verification"][k] * 60
        d[v + "_unique"] = len(hits[v])
    for r in rows:
        check(60 % r["share"] == 0, "unexpected group size")
        for k in COST_KEYS:
            d["x_" + k] += r["extraction"].get(k, 0) * (60 // r["share"])
    for a, b in PAIRS:
        key = a + "_" + b + "_"
        d[key + "gained"] = len(hits[b] - hits[a])
        d[key + "lost"] = len(hits[a] - hits[b])
        for r in rows:
            if r["gate"] or r["coverage"] in rules.CLOSED:
                continue
            x = r[a][1] in rules.CLOSED
            y = r[b][1] in rules.CLOSED
            d[key + "new"] += int(y and not x)
            d[key + "removed"] += int(x and not y)
    return {k: n for k, n in d.items() if n}


def family_counts(rows):
    families = defaultdict(list)
    keys = {}
    for r in rows:
        families[r["family"]].append(r)
        if r["fact"]:
            check(
                keys.setdefault(r["fact"], r["family"]) == r["family"],
                "duplicate across families",
            )
    return sorted([cluster(v) for v in families.values()], key=dump)


def group_results(rows):
    result = []
    for s in ("F", "I", "shared"):
        data = [r for r in rows if r["series"] == s]
        for mode in sorted(set(r["mode"] for r in data)):
            groups = defaultdict(list)
            for r in data:
                if r["mode"] == mode:
                    groups[r["call"]].append(r)
            for v in VARIANTS:
                dist = Counter()
                for g in groups.values():
                    bad = sum(
                        not r["gate"]
                        and r["truth"] in ("reject", "open")
                        and r[v][0] == "accept"
                        for r in g
                    )
                    wrong = sum(
                        not r["gate"]
                        and r[v][1] in rules.CLOSED
                        and r["coverage"] not in rules.CLOSED
                        for r in g
                    )
                    unknown = sum(r["truth"] == "disputed" for r in g)
                    missing = sum(r[v][3] for r in g)
                    dist[len(g), bad, wrong, unknown, missing] += 1
                for (size, bad, wrong, unknown, missing), n in sorted(dist.items()):
                    result.append(
                        dict(
                            series=s,
                            mode=mode,
                            variant=v,
                            size=size,
                            wrong_accept=bad,
                            false_closure=wrong,
                            disputed=unknown,
                            technical=missing,
                            groups=n,
                        )
                    )
    return result


def assemble():
    finish.offline("replay")
    rows, logs = private_rows()
    seal = read(launch.SEAL)
    ledger = launch.totals(logs)
    check(
        ledger["sent"] == seal["positions"] or seal["reason"] != "complete",
        "incomplete ledger",
    )
    clusters = {
        s: {scope: family_counts(select(rows, s, scope)) for scope in SCOPES}
        for s in SERIES
    }
    return dict(
        schema=DATASET,
        calls=ledger["sent"],
        attempts=ledger["attempts"],
        tokens=ledger["tokens"],
        positions=seal["positions"],
        reason=seal["reason"],
        cases=sorted((r["public"] for r in rows), key=lambda x: x["case"]),
        operations=operation_table(logs),
        groups=group_results(rows),
        clusters=clusters,
    )


def check_or_export(path, buf, export):
    if export and not path.exists():
        with path.open("xb") as f:
            f.write(buf)
    check(path.read_bytes() == buf, path.name)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--export", action="store_true")
    args = ap.parse_args()
    data = assemble()
    tables = create_tables(data)
    check_or_export(COUNTS, dump(data) + b"\n", args.export)
    for p, buf in tables.items():
        check_or_export(p, buf, args.export)
    print(
        "WKA-02 private replay verified",
        data["calls"],
        "issued,",
        len(tables),
        "tables",
    )


if __name__ == "__main__":
    main()
