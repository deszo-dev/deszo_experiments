"""Offline machine-only replay. No holdout reader, extractor or network client."""

import json
import sys
from collections import Counter
from pathlib import Path
from time import perf_counter
from common import ROOT, HERE, V2, get, put, sealed, sha, check, now, dump, offline
from agreement import examine_v3, totals
from adjudicate import resolve
from articles import new_docs, candidates_v3, frozen
from candidates import inherited, ordered
from diagnostics import prepare_metrics
from history import audit
from transport import freeze_selection, evaluate, dry_check
from dispatch import display
from review import refs
from release import create, validate
from bundle import check_groups

TARGET = ROOT / "releases/ru-facts-v3"
PUBLIC = HERE / "aggregate.json"


def load():
    check(not (ROOT / "REVOKED").exists(), "access withdrawn")
    gate = get(ROOT / "gate.json")
    check(gate["decision"] == "holdout sealed / no scoring", "closed gate")
    for name, digest in gate["files"].items():
        check(
            Path(name).name == name and sha((ROOT / name).read_bytes()) == digest,
            "gate changed",
        )
    articles = new_docs()
    dev = []
    audit_rows = {}
    preserved = {}
    for s in "FIL":
        batch = ordered(inherited(s)) if s == "F" else candidates_v3(s, articles)
        frozen(s, batch)
        audit_rows.update(examine_v3(s, batch))
        dev.extend(d for d in batch if d["split"] == "dev")
        closed = [d for d in batch if d["split"] == "closed"]
        preserved[s] = dict(
            candidates=len(closed),
            tasks=sum(len(d["jobs"]) for d in closed),
            diagnostic=sum(d["diagnostic"] for d in closed),
            possible_tasks=sum(len(d["jobs"]) for d in closed if not d["diagnostic"]),
            possible_families=len({d["family"] for d in closed if not d["diagnostic"]}),
        )
    check(
        len(audit_rows) + sum(v["tasks"] for v in preserved.values()) <= 500, "task cap"
    )
    check_groups(dev)
    return dev, audit_rows, preserved


def provenance(docs):
    a = get(V2 / "dispatcher/attribution.json")
    check(all(a.values()), "legacy rights")
    for d in docs:
        src = d["doc"]["source"]
        check(
            src["attribution"] and src["rights"] and d["split"] == "dev",
            "rights or split",
        )
        if d["series"] == "F":
            check(
                src["rights"].startswith("facts-only")
                and len(d["doc"]["blocks"]) == 14,
                "table boundary",
            )
        else:
            check(
                src["rights"]
                == ("CC BY-SA 4.0" if d["series"] == "L" else "CC BY 4.0"),
                "article rights",
            )
        if "source_key" not in d:
            check(src["attribution"] in a.values(), "missing attribution")
        if d["series"] == "L":
            check(
                len(d["doc"]["blocks"]) >= 12
                and len(d["doc"]["representation"]["text"]) >= 6000,
                "long threshold",
            )
    return {d["id"]: d["doc"]["source"]["attribution"] for d in docs}


def spans(docs):
    blocks, octets = [], []
    for d in docs:
        if d["series"] != "L":
            continue
        for j in d["jobs"]:
            ids = refs(j)
            starts = [d["doc"]["blocks"][i]["range"][0] for i in ids]
            blocks.append(max(ids) - min(ids))
            octets.append(max(starts) - min(starts))

    def describe(x):
        return dict(min=min(x), max=max(x), n=len(x), total=sum(x))

    return dict(blocks=describe(blocks), bytes=describe(octets))


def calculate():
    start = perf_counter()
    inputs, review, holdout = load()
    timings = {"restore": perf_counter() - start}
    docs, decisions = resolve(inputs, review)
    attr = provenance(docs)
    before = freeze_selection(inputs, "pre-dev")
    built = freeze_selection(docs, "dev")
    check(before[0] == built[0] and before[1] == built[1], "dev schedule changed")
    plan, blobs, edges, choices = built
    rows, losses, packets, selectors = evaluate(docs, built)
    timings["review_dispatch"] = perf_counter() - start - timings["restore"]
    ts = perf_counter()
    legacy = audit()
    timings["v2_recount"] = perf_counter() - ts
    ts = perf_counter()
    hist, freq = prepare_metrics(docs, packets)
    timings["diagnostics"] = perf_counter() - ts
    ts = perf_counter()
    dry_check(blobs)
    timings["readers_schema"] = perf_counter() - ts
    calls = {}
    for m in "ABCD":
        names = [k for g in plan for k in g["calls"].get(m, [])]
        calls[m] = dict(n=len(names), bytes=sum(len(blobs[k]) for k in names))
    log = [
        json.loads(line)
        for line in (ROOT / "sources/log.jsonl").read_bytes().splitlines()
    ]
    costs = dict()
    for group in ("robots", "navigation", "I", "L"):
        subset = [
            r
            for r in log
            if (
                "robots"
                if not r["seq"]
                else "navigation" if r["name"].startswith("nav") else r["series"]
            )
            == group
        ]
        costs[group] = dict(
            attempts=len(subset),
            success=sum(r.get("status") == 200 for r in subset),
            bytes=sum(r.get("size", 0) for r in subset),
            seconds=round(sum(r["elapsed"] for r in subset), 3),
        )
    private = {"input/" + k + ".json": v for k, v in blobs.items()}
    key = sealed()["aliases"]
    maps = {d["id"]: {b["id"]: i for i, b in enumerate(display(d, key))} for d in docs}
    for name, data in {
        "dispatcher/schedule": plan,
        "dispatcher/attribution": attr,
        "evaluator/records": docs,
        "evaluator/selection": choices,
        "evaluator/review": review,
        "evaluator/decisions": decisions,
        "evaluator/losses": losses,
        "evaluator/blocks": maps,
        "evaluator/conflicts": edges,
        "evaluator/origin": get(ROOT / "registry.json"),
        "evaluator/gate": get(ROOT / "gate.json"),
        "evaluator/relations": get(ROOT / "relations.json"),
    }.items():
        private[name + ".json"] = dump(data) + b"\n"
    meta = dict(
        release="ru-facts-v3",
        status="PILOT ONLY",
        access="dev",
        documents=len(docs),
        families=len({d["family"] for d in docs}),
        tasks=len(review),
        decisions=len(decisions),
        links=sum(len(j["evidence"]) for d in docs for j in d["jobs"]),
        sets=len(plan),
        conflicts=len(edges),
        calls=calls,
        max_bytes=max(map(len, blobs.values())),
        requests=len(blobs),
        request_bytes=sum(map(len, blobs.values())),
        closed_scored=0,
        extractor_calls=0,
    )
    obs = dict(
        meta=meta,
        review={k: v for k, v in totals(review).items() if v["n"]},
        v2=legacy,
        pairs=[r for r in rows if r["part"] == "dev"],
        sealed=holdout,
        distances=spans(docs),
        selection=selectors,
        times=get(ROOT / "dev-selection.json")["times"],
        technical=costs,
        closest=get(ROOT / "registry.json")["registry"]["closest"],
        alternatives=sum("alternative" in r for r in decisions.values()),
        exclusions=dict(
            short=1, related=sum(r["diagnostic"] for r in holdout.values())
        ),
        edge_types=dict(Counter(e["reason"] for e in edges)),
        attacks=hist,
        frequency=freq,
    )
    private["evaluator/aggregate.json"] = dump(obs) + b"\n"
    return private, meta, obs, {k: round(v, 3) for k, v in timings.items()}


def main(issue):
    sys.addaudithook(offline)
    if issue:
        check(not TARGET.exists() and not PUBLIC.exists(), "already issued")
    files, meta, agg, elapsed = calculate()
    if issue:
        create(TARGET, files, meta)
        put(ROOT / "elapsed.json", dict(utc=now(), seconds=elapsed))
    validate(TARGET, files, meta)
    agg["seconds"] = get(ROOT / "elapsed.json")["seconds"]
    if issue:
        put(PUBLIC, agg)
    check(PUBLIC.read_bytes() == dump(agg) + b"\n", "aggregates changed")
    print("Private replay OK", meta, elapsed)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--issue", action="store_true")
    main(parser.parse_args().issue)
