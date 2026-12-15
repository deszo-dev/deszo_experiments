"""Derive immutable per-research manifests from the two measured KG-07D runs."""

import argparse
from collections import Counter, defaultdict
from itertools import groupby

from common import (
    KG,
    ROOT,
    PRIVATE,
    TASKS,
    create,
    digest,
    encode,
    now,
    read,
    require,
    sha,
)
from live import COHORT
from measure import summary, fetch_summary
from record import verify, publish, validate
from replay import trajectories
from capture import verify_capture
from source import actual, synthetic, ARMS, h

SCOPES = ("control", "live")
PATHS = [
    "kg-07/harness/" + p + ".py"
    for p in (
        "episodes",
        "record",
        "live",
        "capture",
        "source",
        "measure",
        "replay",
        "common",
        "intent",
        "fetch",
    )
]
PATHS += ["kg-07/schemas", "kg-07/plan-v1.json", "kg-07/tasks.json"]


def groups(items, parent):
    if not parent["candidate_set"]:
        return ["controlled"] * len(items)
    archive = PRIVATE / COHORT
    require(
        sha((archive / "candidate.json").read_bytes()) == parent["candidate_set"]
        and sha((archive / "requirements.json").read_bytes()) == parent["requirements"],
        "wrong archive",
    )
    split = read(archive / "candidate.json")["split"]
    original = {q["id"]: q for q in read(archive / "requirements.json")}
    require(
        len(original) == len(items) == len({s["requirement"]["id"] for s in items}),
        "coverage",
    )
    require(
        all(original[q["id"]] == q for q in (s["requirement"] for s in items)),
        "requirement drift",
    )
    return [split[s["requirement"]["subject"].removeprefix("ru:inn:")] for s in items]


def entry(rec, step, source_doc, slot, event, cost):
    q = step["requirement"]
    row = event["record"]
    before, after = row["prior"], row["after"]
    require(
        event["seq"] == rec
        and row["id"] == slot["q"]["id"]
        and slot["requirement"] == q["id"] == cost["requirement"]
        and step["research_id"]
        == slot["research_id"]
        == digest([q["research_id"], step["group"], step["cohort"]])
        and slot["episode"] == step["episode"] == cost["episode"]
        and slot["group"] == step["group"] == cost["group"]
        and slot["cohort"] == step["cohort"] == cost["cohort"]
        and slot["q"]["subject_id"] == q["subject"]
        and slot["receipt"] == h(source_doc),
        "research binding",
    )
    require(
        before["snapshot"] == f"K{rec+1}"
        and after["snapshot"] == f"K{rec+2}"
        and before["requirement"] == slot["q"]["id"]
        and after["requirement"] == slot["next"]["id"]
        and before["as_of"] == slot["q"]["as_of"]
        and after["as_of"] == slot["next"]["as_of"]
        and before["subject"] == after["subject"] == q["subject"]
        and before["dispatch"] == cost["pre"]
        and after["status"] == cost["outcome"],
        "decision binding",
    )
    receipt = row["delivery"]
    if receipt:
        require(
            receipt["position"] == rec + 2 and receipt["id"] == slot["receipt"],
            "delivery binding",
        )
    require(
        bool(receipt) == bool(cost["sent"]) == (before["dispatch"] == "SEND_A")
        and not row["missing_response"],
        "causal delivery",
    )
    return dict(
        requirement=q["id"],
        query=slot["q"]["id"],
        as_of=before["as_of"],
        source=receipt["id"] if receipt else None,
        delivery=receipt,
        response=source_doc.get("response") if receipt else None,
        request=source_doc.get("request") if receipt else None,
        prior=before["id"],
        after=after["id"],
        dispatch=before["dispatch"],
        proof=digest(after["proof"]),
        gap=digest(after["gap"]),
        status=after["status"],
        ontology=[before["ontology"], after["ontology"]],
        usage={
            k: cost[k]
            for k in ("sent", "fetch", "extract", "review", "error", "edges", "added")
        },
    )


def records(job, spec, events, items, receipts, partitions, usage, link):
    require(
        job["arm"] == spec["arm"]
        and len(items)
        == len(usage)
        == len(receipts)
        == len(spec["steps"])
        == len(partitions)
        == len(events) - 1
        == 220,
        "trajectory shape",
    )
    seen = set()
    for key, stream in groupby(
        range(len(items)), key=lambda i: items[i]["research_id"]
    ):
        idx = list(stream)
        first, last = idx[0], idx[-1]
        step = items[first]
        task = step["requirement"]["task"]
        require(
            key not in seen
            and all(
                items[i]["cohort"] == step["cohort"]
                and items[i]["group"] == step["group"]
                and items[i]["requirement"]["task"] == task
                and partitions[i] == partitions[first]
                for i in idx
            ),
            "split or duplicate research",
        )
        seen.add(key)
        rows = [
            entry(i, items[i], receipts[i], spec["steps"][i], events[i], usage[i])
            for i in idx
        ]
        body = dict(
            schema="ResearchEpisode/1",
            parent=link,
            research_id=key,
            prompt=digest(TASKS["tasks"][task - 1]),
            task=task,
            group=step["group"],
            split=partitions[first],
            arm=job["arm"],
            profile=job["profile"],
            input_sha256=job["sha256"],
            initial_snapshot=f"K{first+1}",
            final_snapshot=f"K{last+2}",
            requirements=rows,
            resource_scope="counterfactual",
            currency="RUB",
            incremental_paid_api=0,
            full_cost=None,
        )
        yield dict(id=digest([job["trial"], body]), trial=job["trial"], **body)
    require(len(seen) == 140, "incomplete trajectory")


def accumulate(entries):
    totals = defaultdict(Counter)
    for rec in entries:
        stats = totals[rec["split"]]
        stats["episodes"] += 1
        stats["complete_episodes"] += int(
            all(r["status"] == "SATISFIED" for r in rec["requirements"])
        )
        for r in rec["requirements"]:
            stats["requirements"] += 1
            stats["sufficient"] += int(r["status"] == "SATISFIED")
            stats.update(r["usage"])
    return {k: dict(v) for k, v in totals.items()}


def check_totals(totals, branch):
    counters = sum((Counter(c) for c in totals.values()), Counter())
    for key, metric in [
        ("episodes", "episodes"),
        ("complete_episodes", "sufficient_episodes"),
        ("requirements", "requirements"),
        ("sent", "sent"),
        ("sufficient", "sufficient"),
        ("extract", "extracted"),
        ("review", "review"),
        ("error", "errors"),
        ("edges", "new_edges"),
        ("fetch", "fetch"),
    ]:
        require(counters[key] == branch[metric], "branch reconciliation: " + key)
    require(
        counters["added"] + 2 * counters["requirements"] == branch["db_write_rows"],
        "write rows",
    )


def verify_aggregate(results, parent_folder, manifest, live):
    """Offline verification of the public supplement, including the split denominators."""
    parent = read(parent_folder / "run.json")
    metrics = read(parent_folder / "metrics.json")
    splits = {"held_out": 154, "calibration": 66} if live else {"controlled": 220}
    labels = {prof + "." + arm for prof in metrics for arm in ARMS}
    pairs = len(labels) * 140
    require(
        manifest["status"] == "VERIFIED_EPISODES"
        and manifest["inputs"]["source"] == parent["run"]
        and manifest["candidate_set"] == parent["candidate_set"]
        and manifest["requirements"] == parent["requirements"]
        and manifest["inputs"]["parent_manifest"]
        == results["parent_manifest"]
        == sha((parent_folder / "run.json").read_bytes())
        and manifest["receipts"]["episode_manifests"] == results["root"]
        and manifest["run"] == "episodes-" + results["root"][:12],
        "episode provenance",
    )
    require(
        results["matching_pairs"] == pairs == manifest["decisions"]["pairs"]
        and results["records"] == 2 * pairs
        and results["profiles"] == len(metrics) == (2 if live else 6)
        and results["research_ids"] == results["per_history"] == 140
        and results["split_counts"] == splits
        and set(results["history_roots"]) == set(results["by_history"]) == labels,
        "episode counts",
    )
    for label, counts in results["by_history"].items():
        prof, arm = label.split(".")
        require(
            set(counts) == set(splits)
            and all(
                counts[k]["requirements"] == n and counts[k]["episodes"] == n // 11 * 7
                for k, n in splits.items()
            ),
            "split denominators",
        )
        check_totals(counts, metrics[prof]["branches"][arm])


def reconcile(scope):
    status = read(KG / "status.json")
    folder = ROOT / "runs" / status["runs"]["D_" + scope]
    parent = verify(folder)
    link = sha((folder / "run.json").read_bytes())
    measured = read(folder / "metrics.json")
    source = PRIVATE / parent["run"]
    plan = read(source / "plan.json")
    require(
        plan == read(folder / "run-inputs.json")
        and read(source / "resources.json")
        == read(folder / "resources.json")["process"],
        "unbound raw run",
    )
    require((scope == "live") == bool(plan["live"]), "wrong profile")
    require(bool(parent["candidate_set"]) == bool(plan["live"]), "cohort binding")
    if plan["live"]:
        corpus = PRIVATE / plan["live"]
        require(
            verify_capture(corpus) == read(folder / "collection.json"), "live ledger"
        )
        items, receipts = actual(corpus)
        fetches = fetch_summary(corpus)
    else:
        items, receipts = synthetic()
        fetches = None
    require(
        plan["items"] == digest(items) and plan["receipts"] == digest(receipts),
        "inputs",
    )
    partitions = groups(items, parent)
    ids = set()
    data = bytearray()
    signatures = {}
    costs = {}
    checked = 0
    for job, spec, events in trajectories(source):
        rows, _ = summary(spec, events, receipts, fetches)
        entries = list(
            records(job, spec, events, items, receipts, partitions, rows, link)
        )
        label = job["profile"] + "." + job["arm"]
        signature = digest(
            [{k: v for k, v in e.items() if k not in ("id", "trial")} for e in entries]
        )
        totals = accumulate(entries)
        check_totals(totals, measured[job["profile"]]["branches"][job["arm"]])
        if job["trial"] == 1:
            require(label not in signatures, "duplicate trial")
            signatures[label] = signature
            costs[label] = totals
        else:
            require(
                job["trial"] == 2
                and signatures[label] == signature
                and costs[label] == totals,
                "research drift",
            )
            checked += 1
        for e in entries:
            require(e["id"] not in ids, "duplicate manifest")
            ids.add(e["id"])
            data.extend(encode(validate(e)) + b"\n")
    require(
        len(signatures) == checked == len(ARMS) * len(measured)
        and len(ids) == 280 * checked,
        "missing repeats",
    )
    results = dict(
        parent_manifest=link,
        root=sha(data),
        records=len(ids),
        matching_pairs=checked * 140,
        per_history=140,
        profiles=len(measured),
        research_ids=len({s["research_id"] for s in items}),
        split_counts=dict(Counter(partitions)),
        history_roots=signatures,
        by_history=costs,
    )
    return source / "episode-manifests.jsonl", data, results, parent


def run(scope, write):
    started = now()
    path, raw, results, parent = reconcile(scope)
    package = {"episodes.json": results}
    name = "episodes-" + results["root"][:12]
    target = ROOT / "runs" / ("exp001-kg07-d-" + name.split("-")[-1])
    if write and not path.exists():
        create(path, raw)
    require(
        path.is_file() and not path.is_symlink() and path.read_bytes() == raw,
        "manifest drift",
    )
    if write and not target.exists():
        publish(
            "D",
            name,
            "VERIFIED_EPISODES",
            started,
            dict(
                parent_manifest=results["parent_manifest"],
                source=parent["run"],
                work=parent["inputs"]["work"],
                archive=parent["archive"],
            ),
            package,
            paths=PATHS,
            snapshots=("K1", "K221"),
            candidate=parent["candidate_set"],
            requirements=parent["requirements"],
            receipts={"episode_manifests": results["root"]},
            decisions={"pairs": results["matching_pairs"]},
            cleanup="Same retention as the original local trajectory. No new network access.",
        )
    manifest = verify(target)
    require(manifest["output_sha256"] == digest(package), "public mismatch")
    parent_folder = ROOT / "runs" / read(KG / "status.json")["runs"]["D_" + scope]
    verify_aggregate(results, parent_folder, manifest, scope == "live")
    print(
        scope,
        target.name,
        results["records"],
        "manifests",
        results["matching_pairs"],
        "matched pairs",
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("scope", choices=SCOPES)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    run(args.scope, args.write)
