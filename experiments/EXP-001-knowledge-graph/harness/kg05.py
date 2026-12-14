"""D2 Q02/Q03 paired reads, small-scale screen or repeatable confirmation series."""

import argparse
import json
import shutil
import uuid
from pathlib import Path
from datetime import datetime, timezone

from fixtures import scaling
from fixtures.generate import ROOT, encode, sha
from harness import (
    agebuild,
    isolated as env,
    kg05_build as binaries,
    kg05_stack as stack,
)
from harness import kg05_review as audit
from harness.check import require


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def save(path, obj):
    path.write_text(
        json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n",
        encoding="utf8",
        newline="\n",
    )


def budget(start, size, previous):
    env.check_space(start, env.resources())
    levels = scaling.PLAN["datasets"]["D2_assertions"]
    index = levels.index(size)
    if index:
        require(previous is not None, "provide --previous for capacity planning")
        audit.review(previous)
        m = json.loads((previous / "run.json").read_bytes())
        require(
            m["fixture"]["assertions"] == levels[index - 1] and m["profile"] != "smoke",
            "previous D2 size required",
        )
        forecast = m["next_sizes"][str(size)]
        require(
            not forecast["over_budget"], f"NOT RUN, forecast exceeds budget {forecast}"
        )


def run(args):
    run_id = "exp001-kg05-" + uuid.uuid4().hex[:12]
    print(run_id, flush=True)
    host = env.host()
    start = env.resources()
    budget(start, args.size, args.previous)
    dirty = bool(env.output("git", "status", "--porcelain", "--", "."))
    require(not args.record or not dirty, "commit EXP-001 sources before recording")
    for rdf in (True, False):
        binaries.ensure(run_id + ("-ox" if rdf else "-pg"), rdf)
    agebuild.verify()
    host["images"]["neo4j"] = env.docker(
        "image", "inspect", env.image("neo4j"), "--format", "{{.Id}}"
    )
    work = ROOT / "runs/local" / run_id
    out = work / "report"
    out.mkdir(parents=True)
    payload, data, gold, fixture = scaling.dataset(args.size)
    spec = scaling.requests(data, args.widths, args.profile, args.deadline_ms)
    (work / "load.ndjson").write_bytes(payload)
    (work / "read.json").write_bytes(encode(spec))
    (out / "requests.json").write_bytes(encode(spec) + b"\n")
    m = dict(
        run=run_id,
        profile=args.profile,
        widths=args.widths,
        concurrency=1,
        deadline_ms=args.deadline_ms,
        phase="KG-05",
        started_utc=now(),
        dirty=dirty,
        commit=env.output("git", "rev-parse", "HEAD"),
        sources=audit.sources(),
        fixture=fixture,
        spec_sha256=sha(encode(spec)),
        status="RUNNING",
        environment=env.ENV,
        host=host,
        pins={k: env.PINS[k] for k in ("rust", "postgres", "neo4j")},
        binaries={p.name: sha(p.read_bytes()) for p in (binaries.PG, binaries.OX)},
        age=agebuild.metadata(),
        jvm=stack.JVM,
        page_cache_mib=stack.stack.PAGE_CACHE_MIB,
        tx_timeout_ms=stack.TX_MS,
        phase_limit_s=1800,
        engines={},
        arms={},
        space={"before": start},
        independent_run="NOT RUN",
    )
    baseline = None

    def check(label):
        snap = m["space"][label] = env.resources()
        env.check_space(start, snap)
        save(out / "run.json", m)

    try:
        check("start")
        for engine, arms in stack.MODES.items():
            name = run_id + "-" + engine.lower()
            print(engine, "load", flush=True)
            with stack.store(name, engine) as volume:
                dest = work / (engine + "-load.ndjson")
                db = stack.execute(
                    name, volume, arms[0], "load", work / "load.ndjson", dest
                )
                rows = audit.read_lines(dest)
                audit.validate_load(engine, rows, fixture)
                size = stack.closed(name, engine, volume)
                m["engines"][engine] = dict(load=rows, db_usage=db, closed=size)
                if engine == "B3":
                    require(
                        rows[-1]["projection"]
                        == m["engines"]["B2"]["load"][-1]["projection"],
                        "projection mismatch",
                    )
                print(
                    engine, "roundtrip OK", size["allocated_bytes"], "bytes", flush=True
                )
                check(engine + "-load")
                for arm in arms:
                    print(arm, "read", flush=True)
                    dest = work / (arm + "-read.ndjson")
                    db = stack.execute(
                        name, volume, arm, "read", work / "read.json", dest
                    )
                    rows = audit.read_lines(dest)
                    require(
                        rows[-1]["event"] == "plans" and rows[-2]["event"] == "answers",
                        "unfinished reads",
                    )
                    save(out / (arm + "-plans.json"), rows.pop()["plans"])
                    answers = rows.pop()["by_id"]
                    audit.validate_samples(spec, answers, rows)
                    if baseline is None:
                        require(arm == "B1", "B1 control first")
                        audit.verify_answers(payload, gold, answers)
                        baseline = answers
                        (out / "answers.json").write_bytes(encode(answers) + b"\n")
                    else:
                        require(baseline == answers, f"{arm} answer differences")
                    (out / (arm + ".jsonl")).write_bytes(
                        b"".join(encode(r) + b"\n" for r in rows)
                    )
                    summary = m["arms"][arm] = audit.summary(spec, rows, db)
                    print(
                        arm,
                        len(answers),
                        "full answers verified, median ms",
                        [
                            round(r["median_us"] / 1000, 2)
                            for r in summary["widths"].values()
                        ],
                        flush=True,
                    )
                    check(arm + "-read")
        check("after")
        m["next_sizes"] = audit.forecast(m)
        m["crossover"] = audit.comparison(m["arms"])
        require(
            audit.sources() == m["sources"]
            and (
                not args.record
                or not env.output("git", "status", "--porcelain", "--", ".")
            ),
            "EXP-001 changed during run",
        )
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
    audit.review(out)
    if args.record:
        out = shutil.copytree(out, ROOT / "runs" / run_id)
    print(out.relative_to(ROOT), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--size",
        type=int,
        default=10000,
        choices=scaling.PLAN["datasets"]["D2_assertions"],
    )
    parser.add_argument("--previous", type=Path)
    parser.add_argument(
        "--widths", type=int, nargs="+", default=[1, 4, 10, 16, 25, 50, 100]
    )
    parser.add_argument(
        "--profile", choices=("smoke", "screen", "confirm"), default="screen"
    )
    parser.add_argument("--deadline-ms", type=int, default=120000)
    parser.add_argument("--record", action="store_true")
    run(parser.parse_args())
