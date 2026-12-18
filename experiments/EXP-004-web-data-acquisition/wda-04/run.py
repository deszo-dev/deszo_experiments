"""Prepare a blind manifest, run the pinned reader, then two independent jobs."""

import datetime
import itertools
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from common import ROOT, dump, lines, load, require, save, sha
from packet import PROFILES, RIGHTS, assemble, local, store_snapshot
from supervisor import batch

MODES = ("initial", "both")
TMP = ROOT / ".temp"


def binary(reader):
    return reader / ".venv/Scripts/python.exe"


def digest(path):
    return sha(Path(path).read_bytes())


def templates():
    return {k: load(ROOT / "templates" / (k + ".json")) for k in MODES}


def jsonl(path, data):
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_bytes(b"".join(dump(row) + b"\n" for row in data))


def ingest(reader, manifest, out, reverse=False):
    """Copy only permitted payloads and non-answer metadata into a fresh input directory."""
    root = manifest.parent
    index = load(manifest)
    order = sorted(index, key=lambda v: (index[v]["kind"], v), reverse=reverse)
    plan = {}
    TMP.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=TMP) as tmp:
        src = Path(tmp)
        for key in order:
            meta = index[key]
            permitted = meta.get("rights", meta.get("source", {}).get("rights"))
            require(
                permitted == RIGHTS
                and meta.get("source", {}).get("rights", permitted) == permitted,
                "rights",
            )
            data = local(root, meta["ref"]).read_bytes()
            require(
                len(data) == meta["bytes"] and sha(data) == meta["sha256"], "input_hash"
            )
            ref = sha(data)
            (src / ref).write_bytes(data)
            plan[key] = dict(
                kind=meta["kind"],
                document_id=meta.get("document_id", key),
                rights=RIGHTS,
                sha256=ref,
                bytes=len(data),
                ref=ref,
                source={
                    k: v
                    for k, v in meta.get("source", {}).items()
                    if k in ("rights", "url", "final", "parent", "origin")
                },
            )
        (src / "manifest.json").write_bytes(
            json.dumps(plan, ensure_ascii=False).encode()
        )
        require(not out.exists(), "immutable_output")
        result = subprocess.run(
            [binary(reader), "-B", "run.py", "ingest", src / "manifest.json", out],
            cwd=reader,
            capture_output=True,
        )
        require(
            result.returncode == 0,
            "reader_exit_"
            + str(result.returncode)
            + ":"
            + result.stderr.decode(errors="replace")[-160:],
        )
    require([r["id"] for r in lines(out / "attempts.jsonl")] == order, "reader_order")


def collect(manifest, parsed):
    attempts = lines(parsed / "attempts.jsonl")
    entries = load(manifest)
    candidates = lines(parsed / "candidates.jsonl")
    require(
        len(entries) == len(attempts) and set(entries) == {v["id"] for v in attempts},
        "missing_documents",
    )
    out = {}
    for entry in attempts:
        key = entry["id"]
        m = entries[key]
        require(
            m["sha256"] == entry["version"] and m["kind"] == entry["kind"],
            "parser_manifest",
        )
        if entry.get("address"):
            packet = assemble(manifest.parent, parsed, m, entry["address"], candidates)
            require(
                [r["address"] for r in packet["rows"]] == entry["addresses"],
                "missing_candidates",
            )
            out[key] = packet
    require(
        len(candidates) == sum(len(p["rows"]) for p in out.values()), "extra_candidate"
    )
    return attempts, out


def extract_run(attempts, packets, dest, reverse=False, only_control=False):
    base = templates()
    operations = []
    # Order across formats, profiles and documents is fully reversed on pass two.
    groups = itertools.groupby(attempts, key=lambda a: a["kind"])
    answers = []
    for kind, group in groups:
        inputs = list(group)
        profiles = ["E00"] if only_control else PROFILES[kind]
        for profile in profiles[::-1] if reverse else profiles:
            eligible = [v for v in inputs if v["id"] in packets]
            requests = [
                dict(packet=packets[v["id"]], profile=profile, **base) for v in eligible
            ]
            results = list(batch("extract", requests))
            require(len(results) == len(eligible), "missing_results")
            jobs = iter(results)
            for v in inputs:
                doc = v["id"]
                log = dict(
                    id=doc,
                    version=v["version"],
                    profile=profile,
                    kind=kind,
                    parser_reason=v["reason"],
                    address=v.get("address"),
                    index=len(answers),
                )
                if doc not in packets:
                    log.update(error=v["reason"] or "parse_failed")
                    answers.append(None)
                else:
                    cost, reply = next(jobs)
                    log.update(
                        extract=cost, costs=reply.get("costs"), error=reply.get("error")
                    )
                    values = reply.get("outputs")
                    answers.append(values)
                    if values is not None:
                        log["outputs"] = {
                            name: sha(dump(obj)) for name, obj in values.items()
                        }
                operations.append(log)
            print(dest.name, kind, profile, len(inputs), flush=True)
    save(dest / "answers.json.gz", answers)
    jsonl(dest / "operations.jsonl", operations)
    return operations, answers


def check_jobs(dest, packets, operations, answers):
    # These jobs cannot import the extractor or see its code directory.
    base = templates()
    todo = [
        (op, ans)
        for op, ans in zip(operations, answers, strict=True)
        if ans is not None
    ]
    requests = [
        dict(
            packet=packets[op["id"]],
            pages={k: v["rows"] for k, v in ans.items()},
            **base,
        )
        for op, ans in todo
    ]
    checks = []
    for (op, _), (cost, reply) in zip(todo, batch("reopen", requests), strict=True):
        checks.append(dict(index=op["index"], cost=cost, **reply))
    jsonl(dest / "reopen.jsonl", checks)


def publish(manifest, parsed, dest, reverse=False, only_control=False):
    require(not dest.exists(), "immutable_output")
    attempts, packets = collect(manifest, parsed)
    dest.mkdir(exist_ok=False, parents=True)
    jsonl(dest / "parser.jsonl", attempts)
    save(dest / "export-cost.json", load(parsed / "export-cost.json"))
    store_snapshot(dest, packets.values())
    operations, answers = extract_run(attempts, packets, dest, reverse, only_control)
    check_jobs(dest, packets, operations, answers)


def manifests(root):
    return {
        p.relative_to(root).as_posix(): digest(p)
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def measure(reader, manifest):
    from register import check_freeze

    registration = check_freeze(reader)
    require(
        digest(manifest) == load(ROOT / "partition.json")["holdout"]["manifest.json"],
        "unregistered_manifest",
    )
    dest = ROOT / "sealed"
    require(not dest.exists() and not (ROOT / "seal.json").exists(), "already_run")
    require(not (ROOT / "holdout").exists(), "already_revealed")
    for step in (1, 2):
        parsed = TMP / ("pass" + str(step))
        ingest(reader, manifest, parsed, step == 2)
        publish(manifest, parsed, dest / str(step), step == 2)
    check_freeze(reader)
    save(
        ROOT / "seal.json",
        dict(
            at=datetime.datetime.now(datetime.UTC).isoformat(),
            registration=digest(ROOT / "freeze.json"),
            reader=registration["reader"],
            files=manifests(dest),
        ),
    )
    print("Sealed", digest(ROOT / "seal.json"))


if __name__ == "__main__":
    require(Path.cwd().resolve() == ROOT, "run from wda-04")
    mode = sys.argv[1]
    reader = Path(sys.argv[2]).resolve()
    if mode == "measure":
        measure(reader, Path(sys.argv[3]).resolve())
    elif mode in ("dev", "regression"):
        manifest = (
            ROOT / "open/manifest.json"
            if mode == "dev"
            else TMP / "history/manifest.json"
        )
        parsed = TMP / (mode + "-read")
        ingest(reader, manifest, parsed)
        publish(
            manifest,
            parsed,
            ROOT / "dev" if mode == "dev" else TMP / mode,
            only_control=mode == "regression",
        )
    else:
        raise ValueError("mode")
