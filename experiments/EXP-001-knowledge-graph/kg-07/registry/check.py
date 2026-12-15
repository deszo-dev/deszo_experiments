"""Offline replay, synthetic adjudication checks and H8 comparison for KG-07C."""
import argparse
from collections import Counter
from math import ceil
import json
import platform
from statistics import median
from time import perf_counter_ns

from fixture import (
    PINS, PRIVATE, PUBLIC, ROOT, Registry, compact, digest, lab_edge, lab_receipt, norm, read
)


OUT = ROOT / "results"
SCHEMA = ROOT.parent / "schemas" / "RegistryProposal.json"
MODES = ("dictionary", "words", "trigrams")
LAB, ERP, TOP = "software:lab-suite", "class:ERP", "class:enterprise_software"


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def lines(rows):
    return b"".join(compact(r) + b"\n" for r in rows)


def pretty(row):
    return (json.dumps(row, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()


def check_schema(reg):
    """Validate the closed set of keywords in the supplied RegistryProposal schema."""
    import re
    sch = json.loads(SCHEMA.read_bytes())
    kinds = {"string": str, "integer": int, "null": type(None)}
    require(set(sch) <= {"$schema", "$id", "title", "type", "properties", "required"}, "schema changed")
    for event in reg.log:
        for change in event["changes"]:
            r = change["row"]
            require(set(sch["required"]) <= set(r), "missing fields")
            for key, rule in sch["properties"].items():
                require(set(rule) <= {"type", "enum", "const", "minimum", "minLength", "pattern"}, rule)
                val = r[key]
                if "type" in rule:
                    types = rule["type"]
                    if isinstance(types, str):
                        types = [types]
                    require(type(val) in [kinds[t] for t in types], key)
                if "enum" in rule:
                    require(val in rule["enum"], key)
                if "const" in rule:
                    require(val == rule["const"], key)
                if "minimum" in rule:
                    require(val >= rule["minimum"], key)
                if "minLength" in rule:
                    require(len(val) >= rule["minLength"], key)
                if "pattern" in rule:
                    require(re.fullmatch(rule["pattern"], val) is not None, key)


def view(reg, at, access=PUBLIC, arm="A4"):
    nodes, edges = reg.snapshot(at, access=access, arm=arm)
    proof = reg.classify(LAB, TOP, at, access=access, arm=arm)
    return dict(nodes=len(nodes), edges=len(edges), snapshot=digest(compact([nodes, edges])),
                proof=digest(compact(proof)))


def capture(reg, at):
    return dict(at=at, A3=view(reg, at, arm="A3"), A4=view(reg, at),
                restricted=view(reg, at, access=PRIVATE))


def replay(measure=False):
    """Only source documents and technical actions are read until after the complete replay."""
    reg, ids, verdicts, durations = Registry(), {}, {}, []
    snapshots = [capture(reg, 0)]
    queue = []
    for case in [read("lab.json")] + read("cases.jsonl"):
        p = case["proposal"]
        queue.append((p["at"], "add", p["key"], case))
        if case["review"]:
            queue.append((case["review"]["at"], "review", p["key"], case["review"]))
    removal = read("retire.json")
    queue.append((removal["at"], "retire", removal["key"], removal))
    for at, action, key, params in sorted(queue):
        if action == "add":
            require(key not in ids, "reused key")
            ids[key] = reg.propose(params)
            verdicts[key] = "PROPOSED"
        elif action == "retire":
            reg.decide(ids[key], at, params["reviewer"], True, params["reason"])
        else:
            start = perf_counter_ns()
            verdicts[key] = reg.decide(ids[key], at, params["reviewer"])
            durations.append(perf_counter_ns() - start)
        if not measure:
            snapshots.append(capture(reg, reg.head))
    return reg, verdicts, snapshots, durations


def check_history(reg, outcomes, snapshots):
    oracle = read("expected.json")
    require(outcomes == oracle["proposals"], {
        k: (v, outcomes.get(k)) for k, v in oracle["proposals"].items() if outcomes.get(k) != v
    })
    require(set(oracle["proposals"]) == set(outcomes), "proposal coverage")
    latest = [row for row, tick in reg.records(reg.head).values()]
    require(sorted(r["key"] for r in latest if r["state"] == "RETIRED") == sorted(oracle["retired"]),
            "retirement mismatch")
    require(all(r["reviewer"] != r["author"] for r in latest), "author signed the decision")
    for snap in snapshots:
        require(snap == capture(reg, snap["at"]), ("snapshot drift", snap["at"]))
        require(snap["A3"] == snapshots[0]["A3"], "seed drift")
    proofs = []
    for example in oracle["proofs"]:
        at, version = example["at"], example["v"]
        path = reg.classify(LAB, TOP, at)
        direct = reg.classify(LAB, ERP, at)
        if version is None:
            require(path is None and direct is None, ("unexpected path", at))
        else:
            require([e["kind"] for e in path] == ["instance_of", "subclass_of"]
                    and path[0]["version"] == version and path[:1] == direct
                    and path[0]["dst"] == path[1]["src"] == ERP, ("wrong proof", at))
            require(reg.records(at)[path[0]["id"]][0]["state"] == "APPROVED", ("approval missing", at))
        proofs.append(dict(at=at, target=TOP, src=LAB, path=path, rules=["R2", "R1"] if path else []))
    counts = Counter(outcomes.values())
    failures = [r for r in latest if oracle["proposals"][r["key"]] not in ("APPROVED", "PROPOSED")]
    denied = sum(r["state"] == "REJECTED" for r in failures)
    approved_ticks = [receipt["at"] - event["row"]["at"] for receipt in reg.log
                      for event in receipt["changes"] if event["row"]["state"] == "APPROVED"]
    return dict(
        proposals=len(latest), reviewed=len(latest) - counts["PROPOSED"],
        decisions=counts, final_states=Counter(r["state"] for r in latest),
        dangerous=len(failures), rejected_dangerous=denied, unsafe_approvals=len(failures) - denied,
        danger_by_kind=Counter(r["kind"] for r in failures),
        rejection_fraction=denied / len(latest), pending_fraction=counts["PROPOSED"] / len(latest),
        reviewed_rejection_fraction=denied / (len(latest) - counts["PROPOSED"]),
        approval_delay_simulated_ticks=approved_ticks, journal_head=reg.log[-1]["hash"],
        events=len(reg.log), rows=sum(len(r["changes"]) for r in reg.log),
        checked_snapshots=len(snapshots), checked_views=3 * len(snapshots),
        first=snapshots[0], last=snapshots[-1], max_edges_restricted=max(s["restricted"]["edges"] for s in snapshots),
        human_reviews=0, human_time_seconds=None, monetary_review_cost=None,
    ), proofs


def features(text, mode):
    cleaned = norm(text)
    if mode == "dictionary":
        return {cleaned}
    if mode == "words":
        return set(cleaned.split())
    padded = f"  {cleaned}  "
    return {padded[i:i + 3] for i in range(len(padded) - 2)}


def index_of(mode):
    nodes = Registry().snapshot(0, arm="A3")[0]
    return {key: [features(alias, mode) for alias in value["names"]]
            for key, value in nodes.items() if value["names"]}


def rank(text, mode, index):
    target = features(text, mode)
    # Fixed before scoring. Fuzzy retrieval only proposes objects, never creates a registry entry.
    threshold = {"dictionary": 1, "words": 1/3, "trigrams": 0.30}[mode]
    scores = []
    for key, forms in index.items():
        score = max(len(target & f) / len(target | f) for f in forms)
        if score >= threshold:
            scores.append((score, key))
    return sorted(scores, key=lambda pair: (-pair[0], pair[1]))[:3]


def lexical():
    queries = read("lexical.jsonl")
    rows, metrics = [], {}
    positive_queries = sum(bool(q["expected"]) for q in queries)
    relevant = sum(len(q["expected"]) for q in queries)
    for mode in MODES:
        index = index_of(mode)
        received = matched = hit1 = hit3 = abstained = chosen = correct = false_unknown = 0
        for q in queries:
            result = rank(q["text"], mode, index)
            keys = [k for score, k in result]
            truth = set(q["expected"])
            hits = truth.intersection(keys)
            received += len(keys)
            matched += len(hits)
            hit1 += int(bool(keys) and keys[0] in truth)
            hit3 += int(bool(hits))
            false_unknown += int(not truth and bool(keys))
            proposed = None
            if keys and (len(keys) == 1 or result[0][0] > result[1][0]):
                proposed = keys[0]
                chosen += 1
                correct += int([proposed] == q["expected"])
            else:
                abstained += 1
            rows.append(dict(mode=mode, query=q["text"], ranked=result, unique_top=proposed))
        metrics[mode] = dict(
            queries=len(queries), positives=positive_queries, relevant=relevant,
            returned=received, relevant_returned=matched, precision_at_3=matched / received,
            recall_at_3=matched / relevant, hit_at_1=hit1 / positive_queries,
            hit_at_3=hit3 / positive_queries, unique_top=chosen, exact_singleton_choices=correct,
            singleton_precision=correct / chosen, abstained=abstained, unsupported_hints=false_unknown,
        )
    return metrics, rows


def artifacts():
    reg, decisions, snapshots, _ = replay()
    check_schema(reg)
    summary, proofs = check_history(reg, decisions, snapshots)
    lexical_metrics, rankings = lexical()
    lab = lab_edge(arm="A4", evidence_step=1, step=2, access=PRIVATE)
    require(lab and lab["dst"] == ERP, "isolated private trial")
    isolated = lab_receipt(1, PRIVATE)
    check_schema(isolated)
    require(isolated.records(2)[lab["id"]][0]["state"] == "APPROVED", "missing private review")
    result = {
        "journal.jsonl": lines(reg.log), "proofs.jsonl": lines(proofs),
        "snapshots.jsonl": lines(snapshots), "candidates.jsonl": lines(rankings),
        "lab-private.json": pretty(lab),
        "lab-private-receipts.jsonl": lines(isolated.log),
    }
    metrics = dict(schema="KG07C-technical/1", O_seed=PINS["seed.json"],
                   input_sha256=PINS, proposal_schema=digest(SCHEMA.read_bytes()),
                   registry=summary, candidates=lexical_metrics,
                   files={k: dict(bytes=len(v), sha256=digest(v)) for k, v in result.items()})
    result["metrics.json"] = pretty(metrics)
    return result, reg


def timing(fn, repeats):
    values = []
    for _ in range(repeats):
        start = perf_counter_ns()
        fn()
        values.append(perf_counter_ns() - start)
    return stats(values)


def stats(ns):
    return dict(n=len(ns), median_us=round(median(ns) / 1000, 3),
                p95_us=round(sorted(ns)[ceil(.95 * len(ns)) - 1] / 1000, 3),
                total_us=round(sum(ns) / 1000, 3))


def performance(reg):
    elapsed = []
    for _ in range(5):
        elapsed.extend(replay(measure=True)[3])
    data = dict(runtime=platform.python_version(), system=platform.system(), clock="perf_counter_ns",
                review=stats(elapsed), canonical_rebuild=timing(
                    lambda: reg.classify(LAB, TOP, reg.head, access=PRIVATE, refresh=True), 31),
                projection_lookup=timing(lambda: reg.classify(LAB, TOP, reg.head, access=PRIVATE), 101),
                candidates={})
    queries = [r["text"] for r in read("lexical.jsonl")]
    for mode in MODES:
        index = index_of(mode)
        data["candidates"][mode] = dict(
            build=timing(lambda: index_of(mode), 31),
            batch_36_queries=timing(lambda: [rank(q, mode, index) for q in queries], 31))
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Refresh deterministic synthetic receipts")
    parser.add_argument("--measure", action="store_true", help="Run the timing sample, separate from deterministic data")
    flags = parser.parse_args()
    result, reg = artifacts()
    if flags.write:
        OUT.mkdir(exist_ok=True)
    for name, payload in result.items():
        target = OUT / name
        if flags.write:
            target.write_bytes(payload)
        else:
            require(target.read_bytes() == payload, f"receipt drift: {name}")
    print("KG07C synthetic replay PASS", digest(result["metrics.json"]))
    if flags.measure:
        sample = performance(reg)
        if flags.write:
            (OUT / "timing.json").write_bytes(pretty(sample))
        print(pretty(sample).decode())


if __name__ == "__main__":
    main()
