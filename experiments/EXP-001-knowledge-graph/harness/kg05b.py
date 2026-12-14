"""KG-05B/C/D. Scoped reads, bounded loading and independent confirmation processes."""

import argparse
import json
import multiprocessing
import shutil
import uuid
from pathlib import Path
from fixtures.generate import ROOT, encode, sha
from harness import (
    agebuild,
    isolated as env,
    kg05_build as binaries,
    kg05_stack as stack,
    kg05_review as audit,
    kg05b_stack as runner,
    kg05b_data as data,
    kg05b_review as check,
)
from harness.kg05 import now, save
from harness.check import require


def capacity(series, engines, start, previous):
    size = check.SIZES[series]
    env.check_space(start, start)
    if size == 10000:
        return {}
    require(previous, "choose the preceding measured size with --previous")
    source = check.review(previous)
    f = source["fixture"]
    require(f["assertions"] * 10 == size and not f["branched"], "preceding flat series")
    s = env.ENV["storage"]
    disk = min(
        s["max_run_growth_gib"] * env.GIB,
        start["host_free"]
        - max(
            s["host_reserve_gib"] * env.GIB,
            start["host_bytes"] * s["host_reserve_percent"] // 100,
        )
        - env.GIB,
        start["guest_free"] - (s["guest_reserve_gib"] + 1) * env.GIB,
    )
    result = {}
    for e in engines:
        measured = source["engines"][e]
        allocation = (
            env.ENV["stack_limits"] if e == "B3" else env.ENV["allocation"]["harness"]
        )
        # No full export at scale. The worker holds one chunk and the query list.
        peak = measured["load"][-1]["usage"]["peak_bytes"]
        request = 18 * f["companies"] * 1024 * 10
        estimate = dict(
            previous=source["run"],
            disk_limit=disk,
            disk_bytes=10 * (f["input_bytes"] + measured["closed"]["allocated_bytes"]),
            load_seconds=round(10 * measured["load"][-1]["stream_us"] / 1e6, 3),
            worker_bytes=peak + request,
            worker_limit=allocation["memory_mib"] * 2**20,
        )
        result[e] = estimate
        print(e, "projection", estimate, flush=True)
        require(
            estimate["disk_bytes"] < disk
            and estimate["load_seconds"] < 1800
            and estimate["worker_bytes"] < estimate["worker_limit"],
            "capacity estimate exceeds limits",
        )
    return result


def spool(size, branched, source, manifest, oracle):
    # The generator exits before the DB starts. Gold and witnesses stay on the host.
    base, gold, fixture, proofs = data.prepare(size, branched, source)
    save(manifest, fixture)
    with oracle.open("w", encoding="utf8", newline="\n") as f:
        json.dump([base, gold, proofs], f, ensure_ascii=False, separators=(",", ":"))


def restore(oracle, fixture):
    with oracle.open("r", encoding="utf8") as f:
        base, gold, proofs = json.load(f)
    require(
        sha(encode(base)) == fixture["request_sha256"]
        and sha(encode(gold)) == fixture["gold_sha256"],
        "spool identity",
    )
    return base, gold, {k: tuple(v) for k, v in proofs.items()}


def run(args):
    series = args.series
    size = check.SIZES[series]
    branched = series in ("branch", "confirm")
    engines = args.engines or (
        ["B1-C"] if series in ("confirm", "100k", "1m") else list(check.ENGINES)
    )
    require(
        len(engines) == len(set(engines))
        and (series != "confirm" or engines == ["B1-C"]),
        "engine selection",
    )
    run_id = "exp001-kg05b-" + uuid.uuid4().hex[:12]
    print(run_id, series, engines, flush=True)
    host = env.host()
    start = runner.resources()
    projection = capacity(series, engines, start, args.previous)
    dirty = bool(
        env.output(
            "git",
            "status",
            "--porcelain",
            "--",
            "harness",
            "adapters",
            "fixtures",
            "kg-00",
            "Cargo.toml",
            "Cargo.lock",
            "PROTOCOL.md",
        )
    )
    require(not dirty, "commit benchmark sources before recording")
    binaries.ensure(run_id + "-build", False)
    if "B2" in engines:
        agebuild.verify()
    if "B3" in engines:
        host["images"]["neo4j"] = env.docker(
            "image", "inspect", env.image("neo4j"), "--format", "{{.Id}}"
        )
    work = ROOT / "runs/local" / run_id
    out = work / "report"
    out.mkdir(parents=True)
    source = work / "stream.ndjson"
    m = dict(
        run=run_id,
        series=series,
        started_utc=now(),
        commit=env.output("git", "rev-parse", "HEAD"),
        sources=audit.sources(),
        dirty=dirty,
        environment=env.ENV,
        host=host,
        pins={k: env.PINS[k] for k in host["images"]},
        binary_sha256=sha(binaries.PG.read_bytes()),
        age=agebuild.metadata() if "B2" in engines else None,
        jvm=stack.JVM if "B3" in engines else None,
        page_cache_mib=stack.stack.PAGE_CACHE_MIB,
        tx_timeout_ms=stack.TX_MS,
        phase_limit_s=1800,
        capacity_probe=(
            "Docker Desktop df + MemAvailable, Windows disk + RAM"
            if env.WINDOWS
            else "native"
        ),
        capacity=projection,
        status="RUNNING",
        engines={},
        arms={},
        space={"before": start},
    )
    audit.verify_sources(m)

    def checkpoint(tag):
        snap = m["space"][tag] = runner.resources()
        env.check_space(start, snap)
        save(out / "run.json", m)

    baseline = {}
    manifest = work / "fixture.json"
    oracle = work / "oracle.json"
    try:
        if size >= 1000000:
            child = multiprocessing.get_context("spawn").Process(
                target=spool, args=(size, branched, source, manifest, oracle)
            )
            child.start()
            child.join()
            require(child.exitcode == 0, "fixture generator failed")
            fixture = json.loads(manifest.read_bytes())
        else:
            base, gold, fixture, proofs = data.prepare(size, branched, source)
        m["fixture"] = fixture
        print(
            size,
            fixture["input_bytes"],
            "bytes, chunks",
            len(fixture["parts"]),
            flush=True,
        )
        checkpoint("prepared")
        for e in engines:
            name = run_id + "-" + e.lower()
            print(e, "load", now(), flush=True)
            with stack.store(name, e) as volume:
                dest = work / (e + "-load.jsonl")
                db = runner.invoke(
                    name, volume, e, "load", source, dest, "stream", start, m["space"]
                )
                rows = audit.read_lines(dest)
                check.validate_load(e, fixture, rows)
                closed = stack.closed(name, e, volume)
                m["engines"][e] = dict(load=rows, db_usage=db, closed=closed)
                print(
                    e,
                    "loaded",
                    round(rows[-1]["stream_us"] / 1e6, 2),
                    "s",
                    closed["allocated_bytes"],
                    "bytes",
                    flush=True,
                )
                checkpoint(e + "-load")
                if size >= 1000000:
                    base, gold, proofs = restore(oracle, fixture)
                for key, arm, widths, c, trial in check.jobs(series, e):
                    print(key, "read", now(), flush=True)
                    spec = data.requests(base, branched, widths, c, trial)
                    request = work / "request.json"
                    request.write_bytes(encode(spec))
                    raw = work / "output.jsonl"
                    db = runner.invoke(
                        name,
                        volume,
                        arm,
                        "read",
                        request,
                        raw,
                        key.lower(),
                        start,
                        m["space"],
                    )
                    rows = audit.read_lines(raw)
                    details = rows.pop()
                    result = rows.pop()
                    require(result["event"] == "answers", "answer event")
                    answers = result["by_id"]
                    if rows[0]["event"] == "index":
                        details["index"] = rows.pop(0)
                    stats = check.validate_read(
                        arm, spec, answers, rows, details, fixture, db
                    )
                    audit.verify_answers(b"", gold, answers, proofs)
                    for k, v in answers.items():
                        require(
                            baseline.setdefault(k, v) == v, "different full answers"
                        )
                    (out / (key + ".jsonl")).write_bytes(
                        b"".join(encode(r) + b"\n" for r in rows)
                    )
                    (out / (key + "-details.json")).write_bytes(encode(details) + b"\n")
                    m["arms"][key] = dict(
                        summary=stats,
                        spec_sha256=sha(encode(spec)),
                        schedule=spec["schedule"],
                    )
                    print(
                        key,
                        len(answers),
                        "verified, median ms",
                        [
                            round(v["median_us"] / 1000, 2)
                            for v in stats["widths"].values()
                        ],
                        flush=True,
                    )
                    checkpoint(key)
                if size >= 1000000:
                    del spec, base, gold, proofs
        (out / "answers.json").write_bytes(encode(baseline) + b"\n")
        require(audit.sources() == m["sources"], "sources changed during run")
        checkpoint("after")
        m["status"] = "PASS"
    except BaseException as exc:
        m.update(status="FAILED", error=str(exc))
        raise
    finally:
        m["ended_utc"] = now()
        save(out / "run.json", m)
        (out / "SHA256SUMS").write_text(
            audit.checksums(out), encoding="ascii", newline="\n"
        )
        source.unlink(missing_ok=True)
        manifest.unlink(missing_ok=True)
        oracle.unlink(missing_ok=True)
    if args.record:
        check.review(out)
        out = shutil.copytree(out, ROOT / "runs" / run_id)
    print(out.relative_to(ROOT), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("series", choices=list(check.SIZES))
    parser.add_argument("--engines", nargs="+", choices=list(check.ENGINES))
    parser.add_argument("--previous", type=Path)
    parser.add_argument("--record", action="store_true")
    run(parser.parse_args())
