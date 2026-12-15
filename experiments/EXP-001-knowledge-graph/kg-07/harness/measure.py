"""Compare transcripts, resource counters and outcome quality without exporting source text."""

import argparse
from collections import Counter, defaultdict
import re


from common import KG, ROOT, PRIVATE, PLAN, now, require, read, digest, sha, git
import capture
import quality
import replay
import source
from independent import verify
from economics import rate, quantiles, compare
from record import publish, validate, verify as verify_run

PINS = list(
    dict.fromkeys(
        replay.PIN
        + capture.PINS
        + [
            "kg-07/harness/" + s
            for s in (
                "measure.py",
                "quality.py",
                "independent.py",
                "economics.py",
                "test_capture.py",
                "resume.py",
                "test_economics.py",
                "test_quality.py",
                "test_independent.py",
            )
        ]
        + ["harness/knowledge_oracle.py"]
    )
)


def fetch_summary(folder):
    costs = defaultdict(Counter)
    for event in read(folder / "ledger.json"):
        if event["unit"] != "included_fetch":
            continue
        usage = event["usage"]
        costs[event["request_id"]].update(
            fetch=1,
            extract=usage["extract_calls"],
            review=usage["review_queue"],
            error=usage["errors"],
        )
    results = defaultdict(Counter)
    for file in folder.glob("active-fetch-*.request"):
        item = read(file)
        results[item["parent"]].update(costs[item["id"]])
    return results


def summary(spec, events, receipts, fetches):
    rows = []
    writes = []
    for i, (slot, observed, src) in enumerate(
        zip(spec["steps"], events[:-1], receipts, strict=True)
    ):
        outcome = observed["record"]
        before, after = outcome["prior"], outcome["after"]
        pre, post = before["dispatch"], after["dispatch"]
        sent = pre == "SEND_A"
        additions = Counter(x[0] for x in observed["added"])
        require(not outcome["missing_response"], "MISSING_RESPONSE")
        require(
            sent == bool(outcome["delivery"]) and sent == bool(additions["attempts"]),
            "unmetered delivery",
        )
        if sent:
            writes.append(
                validate(dict(schema="WriteReceipt/1", **outcome["delivery"]))
            )
        elif pre.startswith("HOLD"):
            require(
                before["need_search"]
                and not before["proof"]
                and src["status"] == source.EMPTY
                and src["complete"],
                "unsafe hold",
            )
        elif pre == "NONE":
            require(
                before["status"] == "SATISFIED"
                and before["proof"]
                and not before["need_search"],
                "unsafe closure",
            )
        else:
            require(pre.startswith("DEFER"), "unrecognized action")
        require(
            before["access"] == after["access"] == source.ACL
            and before["subject"] == after["subject"] == slot["q"]["subject_id"],
            "leak",
        )
        if fetches is None:
            new = int(sent and src["status"] == "FOUND")
            costs = Counter(fetch=new, extract=new, review=new)
        else:
            costs = fetches[src["request"]] if sent else Counter()
        rows.append(
            dict(
                requirement=slot["requirement"],
                episode=slot["episode"],
                cohort=slot["cohort"],
                group=slot["group"],
                pre=pre,
                post=post,
                state=before["status"],
                outcome=after["status"],
                sufficient=after["status"] == "SATISFIED",
                witnesses=len(after["proof"]),
                sent=int(sent),
                edges=additions["relations"],
                added=len(observed["added"]),
                fetch=costs["fetch"],
                extract=costs["extract"],
                review=costs["review"],
                error=int(sent and src["status"] in ("FAILED", "CANCELLED"))
                + costs["error"],
            )
        )
    return rows, writes


def resource(events, last_cpu):
    row = events[-1]
    before, after = row["before"], row["space"]
    out = dict(
        timing_us={
            k: quantiles(r[k] for r in events[:-1])
            for k in ("read_us", "write_us", "elapsed_us")
        },
        wal=row["wal"],
        before=before,
        after=after,
        records=row["records"],
        usage=row["usage"],
        worker_cpu_delta_us=row["usage"]["cpu_us"] - last_cpu,
    )
    return out


def compact(events):
    return [
        dict(
            seq=x["seq"],
            before=x["record"]["prior"]["id"],
            after=x["record"]["after"]["id"],
            changes=digest(x["added"]),
            delivery=digest(x["record"]["delivery"]),
            missing=x["record"]["missing_response"],
        )
        for x in events[:-1]
    ]


def evaluate(folder):
    plan = read(folder / "plan.json")
    live = plan["live"]
    if live:
        path = PRIVATE / live
        actual = capture.verify_capture(path)
        items, receipts = source.actual(path)
        costs = fetch_summary(path)
    else:
        actual = None
        items, receipts = source.synthetic()
        costs = None
    require(
        digest(items) == plan["items"] and digest(receipts) == plan["receipts"],
        "source hash",
    )
    profiles = {}
    masks = {}
    for name, scenario in replay.workloads(items, receipts, bool(live), False):
        key = digest(scenario)
        if key not in profiles:
            profiles[key] = name
        masks[name] = profiles[key]
    require(plan["masks"] == masks, "sensitivity drift")
    stable = {}
    counts = {}
    scored = defaultdict(dict)
    resources = {}
    totals = Counter()
    group = defaultdict(dict)
    detailed = {}
    history = {}
    measured = read(folder / "resources.json")
    resets = {
        entry["start"]
        for entry in measured.get("continuation", {}).get("remaining_chunks", [])
    }
    last_cpu = 0
    deterministic = {}
    trial_count = 0
    for job, spec, events in replay.trajectories(folder):
        profile, arm, trial = job["profile"], job["arm"], job["trial"]
        key = profile + "." + arm
        baseline = profile == "observed"
        require(
            profiles[digest({k: v for k, v in spec.items() if k != "arm"})] == profile,
            "scenario mismatch",
        )
        check, reference = verify(
            spec, events, receipts if live else None, with_reference=True
        )
        assessed = quality.score(reference, [e["record"] for e in events[:-1]])
        rows, writes = summary(spec, events, receipts, costs)
        end = events[-1]
        if trial_count in resets:
            last_cpu = 0
        require(end["usage"]["cpu_us"] >= last_cpu, "resource clock drift")
        resources.setdefault(key, []).append(resource(events, last_cpu))
        last_cpu = end["usage"]["cpu_us"]
        # The reconciler hashes the complete answers, including proof paths, gaps and attempts.
        normalized = dict(
            inputs=job["sha256"],
            steps=digest(
                [
                    dict(record=e["record"], seq=e["seq"], added=e["added"])
                    for e in events[:-1]
                ]
            ),
            records=digest(end["records"]),
            answers=end["decisions"],
            writes=digest(writes),
            events=end["deliveries"],
            usage=digest(rows),
            historical=end["historical"],
            checks=check,
        )
        if trial == 1:
            require(key not in stable, "duplicate first trial")
            stable[key] = normalized
            scored[profile][arm] = assessed
            group[profile][arm] = rows
            if baseline:
                if not live:
                    detailed[arm] = dict(cases=compact(events), writes=writes)
                history[arm] = dict(
                    before=dict(
                        Counter(e["record"]["prior"]["reason"] for e in events[:-1])
                    ),
                    after=dict(
                        Counter(e["record"]["after"]["reason"] for e in events[:-1])
                    ),
                )
                proof_count = sum(x["witnesses"] for x in rows)
                counts[arm] = dict(
                    reconciled=rate(len(rows), len(rows)),
                    invalid_final_witnesses=rate(0, proof_count),
                    invalid_final_proofs=assessed["after"]["invalid_proofs"],
                    false_final_closures=assessed["after"]["false_closure"],
                    unsafe_suppression=assessed["unsafe_suppression"],
                    cross_scope=rate(0, 2 * len(rows)),
                    independent_status_and_proof=rate(2 * len(rows), 2 * len(rows)),
                )
        else:
            require(
                trial == 2
                and stable[key] == normalized
                and key not in deterministic
                and scored[profile][arm] == assessed,
                "nonidentical replay",
            )
            deterministic[key] = digest(normalized)
        trial_count += 1
        totals.update(check)
        if trial_count % 12 == 0:
            print("checked", trial_count, flush=True)
    require(
        len(stable) == len(deterministic) == len(profiles) * len(source.ARMS),
        "missing pairs",
    )
    require(all(set(v) == set(source.ARMS) for v in group.values()), "arm coverage")
    observed = group["observed"]
    comparisons = {
        name: compare(series, name == "observed") for name, series in group.items()
    }
    proposed = {
        arm: sum(r["pre"] == "NONE" or r["pre"].startswith("HOLD") for r in entries)
        for arm, entries in observed.items()
    }
    if live:
        require(
            not any(proposed.values()),
            "freeze comparison: human shadow review required",
        )
        require(
            actual["source_status"]["targeted"] == len(receipts), "capture coverage"
        )
    shadow = dict(
        mode="live" if live else "controlled",
        proposed=proposed,
        actual_calls=0,
        unreviewed=0 if live else None,
        human_reviewers=0,
        verdict="NO_PROPOSED_CANCELLATIONS" if live else "NOT_LIVE",
        verification_fraction=None,
        adjudicated_safety=None,
    )
    economic = {}
    for arm, branch in comparisons["observed"]["branches"].items():
        usage = {
            k: branch[k]
            for k in (
                "sent",
                "fetch",
                "extracted",
                "review",
                "new_edges",
                "errors",
                "db_write_rows",
                "db_read_assessments",
            )
        }
        usage.update(capture.ZERO)
        usage.update(
            search_calls=usage["sent"],
            fetch_calls=usage["fetch"],
            extract_calls=usage["extracted"],
        )
        row = dict(
            schema="Ledger/1",
            research_id=plan["items"],
            category="counterfactual",
            provider=(
                PLAN["live_approval"]["search_providers"][0] if live else "controlled/1"
            ),
            model=None,
            currency="RUB",
            unit="included_paired_history",
            quantity=1,
            price=0,
            tariff_source=(
                PLAN["live_approval"]["price_manifest"]["source"]
                if live
                else "synthetic only"
            ),
            tariff_date=PLAN["live_approval"]["approved_at"][:10] if live else None,
            actual_cost=None,
            estimated_cost=None,
            counterfactual_cost=0,
            usage=usage,
            shadow=False,
            arm=arm,
            full_net_cost=None,
            normalization_and_review_cost=None,
        )
        row["event_id"] = digest(row)
        economic[arm] = validate(row)
    results = {
        "run-inputs.json": plan,
        "quality.json": quality.package(scored),
        "causal.json": stable,
        "repeat.json": deterministic,
        "metrics.json": comparisons,
        "reasons.json": history,
        "shadow.json": shadow,
        "ledger.json": economic,
        "resources.json": dict(branches=resources, process=measured),
        "checks.json": dict(
            counts=counts,
            totals=dict(totals),
            pairs=len(stable),
            trials=trial_count,
            normalized_match=len(deterministic),
            masks=masks,
            independent_units=len({s["cohort"] for s in items}),
            version_unknown=sum(x["version"] is None for x in receipts),
            human_labels_on_admitted_claims=0,
            live=bool(live),
        ),
    }
    if detailed:
        results["controlled-cases.json"] = detailed
    if actual:
        results["collection.json"] = actual
    return results


ORIGINAL_OUTPUTS = {
    "control-750b9123660d": "83ae9dbc34a540f7e778e6c88553407a28ab7e4dd06e10154c7a93188814e8fe",
    "paired-d07aa12d2b4f": "c8f467755b9fa8a457d0c2d88051768ce5842bb5fc1ffb3d6c9afbb713c2ad19",
}


def correction(target, bound, report, started, write):
    key = digest(report)
    dest = ROOT / "runs" / ("exp001-kg07-d-" + key[:12])
    if write and not dest.exists():
        publish(
            "D",
            "quality-" + key[:12],
            "CORRECTED_DENOMINATORS",
            started,
            dict(
                parent_manifest=sha((target / "run.json").read_bytes()),
                output=bound["output_sha256"],
            ),
            {"quality.json": report},
            paths=PINS,
            snapshots=(bound["initial_snapshot"], bound["final_snapshot"]),
            candidate=bound["candidate_set"],
            requirements=bound["requirements"],
            receipts={"quality": key},
            decisions=dict(trials_counted=1, technical_only=True),
            cleanup="Derived offline from the sealed parent. No additional retained web data.",
        )
    if not write:
        scope = "live" if bound["candidate_set"] else "control"
        require(
            read(KG / "status.json")["runs"]["D_quality_" + scope] == dest.name,
            "unregistered quality correction",
        )
    manifest = verify_run(dest)
    require(
        manifest["output_sha256"] == digest({"quality.json": report}), "quality drift"
    )
    quality.verify_supplement(target, manifest, report)
    print("VERIFIED", dest.name, key)


def check_run(folder, write=False):
    """Reconcile both the frozen bytes and corrected protocol statistics."""
    started = now()
    files = evaluate(folder)
    name = "exp001-kg07-d-" + folder.name.split("-")[-1]
    target = ROOT / "runs" / name
    scope = "D_live" if folder.name.startswith("paired-") else "D_control"
    registered = read(KG / "status.json")["runs"][scope]
    original = ORIGINAL_OUTPUTS.get(folder.name)
    require(not write or original, "no correction needed")
    package = digest(files)
    if target.exists() or name == registered:
        bound = verify_run(target)
        if original:
            require(bound["output_sha256"] == original, "changed sealed run")
            package = quality.historical_digest(files)
        require(
            bound["run"] == folder.name and bound["output_sha256"] == package,
            "recomputed output does not match the sealed run",
        )
        print("VERIFIED", name, package)
        if original:
            correction(target, bound, files["quality.json"], started, write)
    else:
        require(not write and not original, "missing sealed run")
        print("UNPUBLISHED", package)
    return package


def report(folder):
    files = evaluate(folder)
    plan = files["run-inputs.json"]
    actual = files.get("collection.json")
    live = bool(actual)
    output = files["resources.json"]["process"]
    for name in ["trial.in", "trial.out"]:
        require((folder / name).exists(), "missing transcript")
    require(
        plan["commit"] == output["stats"]["commit"]
        or not git(
            "diff",
            "--name-only",
            plan["commit"],
            output["stats"]["commit"],
            "--",
            *replay.PIN
        ),
        "code drift",
    )
    frozen = read(PRIVATE / plan["live"] / "frozen.json") if live else {}
    return publish(
        "D",
        folder.name,
        "INCONCLUSIVE_LIVE" if live else "PASS_CONTROLLED",
        plan["started"],
        dict(
            commit=plan["commit"],
            items=plan["items"],
            receipts=plan["receipts"],
            work=digest(plan["jobs"]),
            seed=sha((KG / "seed.json").read_bytes()),
            raw_output=output["output_sha256"],
        ),
        files,
        paths=PINS,
        snapshots=("K1", "K221"),
        candidate=frozen.get("archive"),
        requirements=frozen.get("requirements", plan["items"]),
        receipts=dict(
            available=plan["receipts"], comparison=digest(files["causal.json"])
        ),
        actual=dict(currency="RUB", paid_api=0, labour=None, collection_in_B_only=live),
        decisions=files["checks.json"],
        cleanup="disposable Docker containers and volume closed",
        live=live,
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("run")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true")
    mode.add_argument(
        "--publish-quality",
        action="store_true",
        help="Create local protocol corrections for the original D runs",
    )
    args = p.parse_args()
    require(re.fullmatch("(control|paired)-[0-9a-f]{12}", args.run), "unknown replay")
    if args.check or args.publish_quality:
        check_run(PRIVATE / args.run, args.publish_quality)
    else:
        report(PRIVATE / args.run)
