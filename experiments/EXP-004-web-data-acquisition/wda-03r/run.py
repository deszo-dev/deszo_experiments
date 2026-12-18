"""Windows controller. All parsing runs inside the existing WDA Job harness."""

import base64
from collections import defaultdict
import importlib.util
import os
import re
import sys
import tempfile
import time
from local import (
    ROOT,
    OLD,
    Path,
    check,
    digest,
    encode,
    jsonl,
    load,
    name,
    resolve,
    save,
    sha,
)
from reader import export, validate

sys.path.append(str(OLD))
spec = importlib.util.spec_from_file_location("wda03_job", OLD / "run.py")
supervisor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(supervisor)
# The original controller launches "worker.py" in cwd, from an explicit Job.
supervisor.ROOT = ROOT
profiles = load(ROOT / "profiles.json")


def prepare(manifest, all_engines=False, variant=0):
    manifest = Path(manifest).resolve()
    source = load(manifest)
    check(isinstance(source, dict) and source, "manifest")
    plan = defaultdict(list)
    queue = []
    for key, v in source.items():
        check(re.fullmatch(r"[\w.-]{1,160}", key), "input_id")
        kind = v["kind"]
        check(kind in profiles["engines"], "unsupported_kind")
        ref = v["ref"]
        doc = v.get("document_id", key)
        check(re.fullmatch(r"[\w.-]{1,160}", doc), "document_id")
        meta = dict(v.get("source", {}))
        policy = meta.get("rights", v.get("rights"))
        check(
            policy == "synthetic_test_only" and v.get("rights", policy) == policy,
            "access_denied",
        )
        url = meta.get("url") or "https://fixture.invalid/" + key
        src = dict(
            origin=meta.get("origin", "local synthetic"),
            rights=policy,
            url=url,
            final=meta.get("final") or url,
            retrieved_at=meta.get("retrieved_at"),
            published_at=meta.get("published_at"),
        )
        if "parent" in meta:
            src.update(parent=meta["parent"])
        path = resolve(manifest.parent, ref)
        data = path.read_bytes()
        check(v["sha256"] == sha(data) and v["bytes"] == len(data), "input_hash")
        m = dict(
            kind=kind,
            document_id=doc,
            ref="objects/" + sha(data),
            sha256=sha(data),
            bytes=len(data),
            source=src,
        )
        for engine in profiles["engines"][kind][: None if all_engines else 1]:
            if all_engines:
                group = plan[(kind, engine)]
            else:
                if not queue or queue[-1][0] != (kind, engine):
                    queue.append(((kind, engine), []))
                group = queue[-1][1]
            group.append(
                dict(
                    id=key,
                    meta=m,
                    engine=engine,
                    variant=variant,
                    data=base64.b64encode(data).decode("ascii"),
                )
            )
    return list(plan.items()) if all_engines else queue


def batch(engine, requests):
    index = 0
    while index < len(requests):
        part = supervisor.batch(engine, requests[index:])
        check(part, "empty_batch")
        for i, (log, obj) in enumerate(part):
            m = log.pop("meta")
            buf = base64.b64decode(log.pop("data"))
            check(not log["network"] and not log["remaining"], "unsafe_worker")
            record = obj.get("record")
            log.update(
                phase="cold" if i == 0 else "warm",
                kind=m["kind"],
                version=m["sha256"],
                input_bytes=len(buf),
                modules=obj["modules"] if "modules" in obj else [],
                raw_bytes=len(encode(obj["raw"])) if "raw" in obj else 0,
                record_bytes=0,
                reason=obj.get("error"),
                addresses=[],
            )
            if record:
                try:
                    validate(record, buf)
                except (ValueError, KeyError, TypeError) as exc:
                    log.update(reason="validation:" + str(exc))
                    record = None
            yield log, record, buf, obj.get("raw")
        index += len(part)


def publish(plan, output, reverse=False, store_raw=False):
    output = Path(output).resolve()
    check(not output.exists(), "immutable_output")
    output.parent.mkdir(parents=True, exist_ok=True)
    dest = Path(tempfile.mkdtemp(dir=output.parent, prefix=".wda-stage-"))
    (dest / "objects").mkdir()
    (dest / "records").mkdir()
    catalog = {}
    attempts = []
    for (kind, engine), requests in plan[::-1] if reverse else plan:
        for log, r, data, raw in batch(engine, requests[::-1] if reverse else requests):
            (dest / "objects" / log["version"]).write_bytes(data)
            if store_raw and raw is not None:
                save(dest / "raw" / (log["id"] + "-" + engine + ".json.gz"), raw)
            if r:
                key = name(r)
                check(key not in catalog, "duplicate_representation")
                blob = encode(r) + b"\n"
                ref = "records/" + sha(blob) + ".json"
                (dest / ref).write_bytes(blob)
                catalog[key] = dict(
                    record=ref,
                    sha256=sha(blob),
                    id=log["id"],
                    engine=engine,
                    rights=r["source"]["rights"],
                )
                log.update(record_bytes=len(blob), address=key)
            attempts.append(log)
        print(output.name, kind, engine, len(requests), flush=True)
    save(dest / "catalog.json", catalog)
    before = time.perf_counter_ns()
    cpu = time.process_time_ns()
    candidates = list(export(dest))
    stream = jsonl(candidates)
    export_cost = dict(
        wall_us=(time.perf_counter_ns() - before) // 1000,
        cpu_us=(time.process_time_ns() - cpu) // 1000,
        output_bytes=len(stream),
    )
    (dest / "candidates.jsonl").write_bytes(stream)
    for log in attempts:
        hits = [
            v
            for v in candidates
            if v["id"] == log["id"] and v["engine"] == log["engine"]
        ]
        log.update(
            addresses=[v["address"] for v in hits], candidate_bytes=len(jsonl(hits))
        )
        if not hits and not log["reason"]:
            log.update(reason="no_rows")
    (dest / "attempts.jsonl").write_bytes(jsonl(attempts))
    save(dest / "export-cost.json", export_cost)
    os.rename(dest, output)


def lock_inputs():
    freeze = load("freeze.json")
    for ref, h in freeze["inputs"].items():
        check(digest(ref) == h, "input " + ref)
    for ref, h in freeze["binaries"].items():
        check(digest(ref) == h, "binary " + ref)
    for ref, h in freeze["modules"].items():
        check(digest(ref) == h, "code " + ref)
    return freeze


def perform(stage):
    lock_inputs()
    check(len(load("checks/guard.json")) == 4, "guard")
    m = {"open": "open", "B": "bridge", "C": "closed"}[stage]
    plan = prepare(Path(m) / "manifest.json", True)
    for n in [0] if stage == "open" else [1, 2]:
        publish(plan, Path("results") / f"{stage}{n}", reverse=n == 2, store_raw=True)


if __name__ == "__main__":
    check(ROOT == Path.cwd().resolve(), "run from wda-03r")
    op = sys.argv[1]
    if op == "guard":
        supervisor.guard()
    elif op == "ingest":
        check(len(sys.argv) == 4, "ingest MANIFEST OUTPUT")
        publish(prepare(sys.argv[2]), sys.argv[3])
    elif op in ("open", "B", "C"):
        perform(op)
    else:
        raise ValueError("operation")
