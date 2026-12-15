"""Generate deterministic causal workloads and run the isolated PostgreSQL worker."""

import argparse
import json
import time
import uuid

import backend
import source
from common import (
    PRIVATE,
    local_run,
    digest,
    encode,
    read,
    save,
    require,
    sha,
    now,
    PLAN,
)
from record import checked_revision

PIN = [
    "kg-07/plan-v1.json",
    "kg-07/tasks.json",
    "kg-07/reference.json",
    "kg-07/seed.json",
    "kg-07/schemas",
    "kg-07/registry",
    "fixtures/generate.py",
    "harness/src",
    "adapters/postgres",
    "Cargo.toml",
    "Cargo.lock",
] + [
    "kg-07/harness/" + s
    for s in (
        "worker.rs",
        "common.py",
        "source.py",
        "replay.py",
        "intent.py",
        "live.py",
        "backend.py",
        "record.py",
    )
]


def workloads(items, receipts, live, smoke):
    variants = {"observed": {}}
    if not smoke:
        for value in PLAN["d3"]["unknown_version_sensitivity"]:
            variants["mask" + str(int(value * 100))] = dict(unknown=value)
        variants["as_of_plus_100d"] = dict(old=True)
    for label, flags in variants.items():
        yield label, source.timeline(items, receipts, live=live, **flags)


def workload(path, items, receipts, live, smoke=False):
    cases = {}
    masks = {}
    for name, spec in workloads(items, receipts, live, smoke):
        # Repeated transformations that induce the identical workload need no additional trial.
        key = digest(spec)
        if key not in cases:
            cases[key] = name, spec
        masks[name] = cases[key][0]
    jobs = []
    with path.open("xb") as file:
        for trial in ([1] if smoke else [1, 2]):
            for name, spec in cases.values():
                for arm in source.ARMS:
                    line = encode(dict(**spec, arm=arm)) + b"\n"
                    jobs.append(
                        dict(trial=trial, profile=name, arm=arm, sha256=sha(line))
                    )
                    file.write(line)
        if smoke:
            miss = [
                dict(
                    receipts[0],
                    status="MISSING_RESPONSE",
                    document=None,
                    complete=False,
                )
            ]
            spec = source.timeline(items[:1], miss)
            spec["tables"] = source.registry(
                list(dict.fromkeys(s["requirement"]["subject"] for s in items))
            )
            line = encode(dict(**spec, arm="A4")) + b"\n"
            jobs.append(dict(trial=1, profile="missing", arm="A4", sha256=sha(line)))
            file.write(line)
    return jobs, masks


def run(live_id=None, smoke=False):
    require(not (smoke and live_id), "smoke only uses fixtures")
    if live_id:
        import re

        require(re.fullmatch(r"live-[0-9a-f]{12}", live_id), "invalid corpus")
        from capture import verify_capture

        verify_capture(PRIVATE / live_id)
    revision = checked_revision(PIN)
    started = now()
    t0 = time.monotonic()
    items, receipts = (
        source.actual(PRIVATE / live_id) if live_id else source.synthetic()
    )
    path = "smoke" if smoke else ("paired" if live_id else "control")
    folder = local_run(path + "-" + uuid.uuid4().hex[:12])
    print(folder.name, flush=True)
    requests, output = folder / "trial.in", folder / "trial.out"
    jobs, masks = workload(requests, items, receipts, bool(live_id), smoke)
    save(
        folder / "plan.json",
        dict(
            commit=revision,
            started=started,
            items=digest(items),
            receipts=digest(receipts),
            live=live_id,
            masks=masks,
            jobs=jobs,
        ),
    )
    print(len(jobs), "trajectories", masks, flush=True)
    stats = backend.execute(requests, output)
    checked_revision(PIN, revision)
    save(
        folder / "resources.json",
        dict(
            stats=stats,
            seconds=time.monotonic() - t0,
            ended=now(),
            output_sha256=file_hash(output),
        ),
    )
    print(folder.name, "completed", flush=True)
    return folder


def file_hash(path):
    import hashlib

    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def trajectories(folder):
    plan = read(folder / "plan.json")
    stats = read(folder / "resources.json")
    require(stats["output_sha256"] == file_hash(folder / "trial.out"), "raw transcript")
    prev = None
    with (folder / "trial.in").open("rb") as stream, (folder / "trial.out").open(
        "rb"
    ) as raw:
        for job in plan["jobs"]:
            line = stream.readline()
            require(sha(line) == job["sha256"], "trajectory drift")
            spec = json.loads(line)
            rows = [json.loads(raw.readline()) for _ in range(len(spec["steps"]) + 1)]
            require(
                spec["arm"] == job["arm"] and rows[-1]["event"] == "trajectory",
                "output alignment",
            )
            yield job, spec, rows
            prev = rows[-1]
        require(prev and not stream.read(1), "trailing input")
        end = json.loads(raw.readline())
        require(end["event"] == "complete" and not raw.read(1), "trailing response")
        require(
            end["guards"]
            == dict(
                unsealed_entity_hidden=True,
                closed_identity_sqlstate="23514",
                partial_revokes=0 if plan["live"] else 5,
            ),
            "security checks",
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--control", action="store_true")
    mode.add_argument("--smoke", action="store_true")
    mode.add_argument("--live")
    options = parser.parse_args()
    run(options.live, options.smoke)
