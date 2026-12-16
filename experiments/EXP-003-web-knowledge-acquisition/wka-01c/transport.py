"""Deterministic dispatcher. Score only after sealing the selection."""

from time import perf_counter
from collections import defaultdict
from common import ROOT, HERE, EXP, CUT, sealed, check, dump, opaque, sha, get, put, now
from dispatch import display, partition, verify
from pairs import classify, sufficient, compare
from selector import FEATURES, select, baseline


def build(docs, timings):
    keys = sealed()
    requests, plan, edges = {}, [], []
    variants = {}
    for d in docs:
        groups, clashes = partition(d["jobs"])
        edges.extend(clashes)
        blocks = display(d, keys["aliases"])
        full = list(range(len(blocks)))
        for group in groups:
            tasks = [dict(id=j["id"], requirement=j["requirement"]) for j in group]
            ids = [t["id"] for t in tasks]
            gid = opaque(keys["order"], "/".join(ids))
            single = group[0]["series"] == "K"
            check(not single or len(group) == 1, "K exposed")
            options = {}
            if not single:
                methods = ["current"]
                if d["split"] == "dev":
                    methods += ["baseline", *FEATURES]
                for method in methods:
                    start = perf_counter()
                    selected = (
                        baseline(blocks, tasks)
                        if method == "baseline"
                        else select(blocks, tasks, d["subject"], method)
                    )
                    timings[d["series"] + "/" + d["split"] + "/" + method] += (
                        perf_counter() - start
                    )
                    options[method] = selected
                check(len({len(s) for s in options.values()}) == 1, "budget drift")
                variants[gid] = options
            ix = full if single else options["current"]
            calls = {}
            for m in "A" if single else "ABCD":
                calls[m] = []
                for sub in ([[t] for t in tasks] if m in "AB" else [tasks]):
                    name = opaque(keys["order"], gid + m + sub[0]["id"])
                    packet = dict(
                        version=d["id"],
                        as_of=CUT,
                        subject=d["subject"],
                        tasks=sub,
                        blocks=[blocks[i] for i in (full if m in "AC" else ix)],
                    )
                    raw = dump(packet)
                    verify(raw, packet, keys["canary"].hex().encode())
                    calls[m].append(name)
                    requests[name] = raw

            def size(seq):
                return sum(len(blocks[i]["text"].encode()) + 1 for i in seq)

            plan.append(
                dict(
                    group=gid,
                    tasks=ids,
                    version=d["id"],
                    calls=calls,
                    single=single,
                    whole=len(full),
                    selected=ix,
                    full_bytes=size(full),
                    kept_bytes=size(ix),
                    access="pilot-dev" if d["split"] == "dev" else "audit-only",
                )
            )
    return plan, requests, edges, variants


def freeze_selection(docs, stage, write=False):
    timings = defaultdict(float)
    plan, blobs, edges, variants = build(docs, timings)
    path = ROOT / (stage + "-selection.json")
    record = dict(
        plan=sha(dump(plan)),
        variants=sha(dump(variants)),
        edges=sha(dump(edges)),
        inputs=sha(dump({k: sha(v) for k, v in blobs.items()})),
        selector=sha((HERE / "selector.py").read_bytes()),
    )
    if write:
        put(path, dict(utc=now(), seal=record, times=dict(timings)))
    check(get(path)["seal"] == record, "changed selection")
    return plan, blobs, edges, variants


def evaluate(docs, built):
    plan, blobs, edges, variants = built
    rows, losses, packets = compare(docs, plan, blobs, sealed()["aliases"])
    docs_by_id = {d["id"]: d for d in docs}
    summary = {}
    for g in plan:
        d = docs_by_id[g["version"]]
        if d["split"] != "dev" or g["single"]:
            continue
        jobs = [j for j in d["jobs"] if j["id"] in g["tasks"]]
        blocks = packets[g["group"]]["C"][0]["blocks"]
        for method, ix in variants[g["group"]].items():
            key = d["series"] + "/" + method
            a = summary.setdefault(
                key, dict(sets=0, total=0, hits=0, full_bytes=0, kept_bytes=0, blocks=0)
            )
            a["sets"] += 1
            a["total"] += len(jobs)
            a["full_bytes"] += g["full_bytes"]
            a["kept_bytes"] += sum(1 + len(blocks[i]["text"].encode()) for i in ix)
            a["blocks"] += len(ix)
            a["hits"] += sum(
                sufficient(classify(j, set(ix), set(range(len(blocks))))) for j in jobs
            )
    return rows, losses, packets, summary


def dry_check(blobs):
    from jsonschema import Draft202012Validator
    import json
    import dispatch

    version = get(EXP / "wka-01b/schema.json")
    check(version == get(HERE / "schema.json"), "input contract")
    validator = Draft202012Validator(version)
    for raw in blobs.values():
        check(validator.is_valid(json.loads(raw)), "input schema")
    dispatch.BASE = ROOT
    dispatch.probes(blobs)
