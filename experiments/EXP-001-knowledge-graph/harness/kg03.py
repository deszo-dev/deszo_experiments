"""KG-03. Compare B1, PostgreSQL + AGE B2 and embedded Neo4j Community B3."""

import argparse
import shutil
import uuid
from datetime import datetime, timezone

from fixtures import adversarial, history
from fixtures.generate import ROOT, generate, sha, encode
from harness import (
    agebuild,
    isolated as env,
    kg02,
    kg03_checks,
    oxbuild,
    oxigraph,
    property_stack as stack,
    run as pg,
    temporal,
)
from harness.check import digest, require, verify
from harness.negative_controls import check_tampering
from harness.kg02 import read

PRIOR = ROOT / "runs/exp001-kg02-fdffcf6d5b35/run.json"
OPERATIONS = ROOT / "runs/exp001-kg01-6f457d159011/storage.json"


def sources():
    return pg.sources() | {
        path.relative_to(ROOT).as_posix(): sha(
            path.read_bytes().replace(b"\r\n", b"\n")
        )
        for path in [
            ROOT / "fixtures/history.py",
            ROOT / "fixtures/integrity.py",
            *sorted((ROOT / "kg-00").glob("*")),
        ]
        if path.is_file() and not path.name.startswith(".")
    }


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def modified():
    return bool(env.output("git", "status", "--porcelain", "--", "."))


def capacity(meta, phase):
    snap = meta["space"][phase] = env.resources()
    env.check_space(meta["space"]["before"], snap)


def check_graph(doc, data, expected, arm):
    if arm == "B2":
        require(
            doc["info"]["age"] == env.PINS["age"]["version"]
            and doc["info"]["postgres"].split()[0] == env.PINS["postgres"]["version"],
            "AGE or PG version",
        )
    else:
        require(
            doc["info"]
            == [["Neo4j Kernel", env.PINS["neo4j"]["version"], "community"]],
            "Neo4j version or edition",
        )
    k1 = {
        k: [r for r in rows if r.get("at", 1) == 1]
        for k, rows in data["tables"].items()
    }
    for phase, tables in (("k1", k1), ("final", data["tables"])):
        require(
            doc[phase]["records"] == oxigraph.table_hashes(tables),
            f"{phase} canonical data",
        )
        require(
            doc[phase]["projection"]["nodes"]["count"]
            == sum(map(len, tables.values())),
            f"{phase} graph coverage",
        )
    early = [
        a for q, a in zip(data["queries"], expected, strict=True) if q["snapshot"] == 1
    ]
    require(
        doc["k1"]["answers"] == dict(count=len(early), sha256=digest(early)),
        f"{arm} K1",
    )
    require(encode(doc["answers"]) == encode(expected), f"{arm} full answer mismatch")


def check_probes(doc, out, arm):
    control = read(OPERATIONS)["operations"]
    probe = doc["probes"]
    (via,) = probe["supply"]
    require(
        via[::2] == control["PATH_ONLY"]["path"] and not probe["direct"], "supplies"
    )
    archive = control["ARCHIVE_JOIN"]
    (proof,) = archive["proof"]
    for m in probe["archive"]:
        require(
            m["result"] == archive["assessment"]
            and m["candidates"] == archive["candidates"]
            and m["proof"]
            == [
                [
                    *archive["candidates"],
                    *(
                        proof[f]
                        for f in (
                            "assertion",
                            "observation",
                            "evidence",
                            "source_version",
                            "source",
                        )
                    ),
                ]
            ],
            "archive join",
        )
    plans = doc["plans"]
    require(
        len(plans) == 6 and all(plan["explain"] for plan in plans.values()),
        "missing plan",
    )
    if arm == "B2":
        for key in ("archive > 10", "archive >= 11"):
            plan = encode(plans[key]["explain"]["plan"])
            require(
                b'"Relation Name":"archive"' in plan
                and b'"Relation Name":"Assertion"' in plan,
                "incomplete join plan",
            )
    pg.save(out / f"{arm}-plans.json", plans)


def exercise(meta, work, out, name, data, reference, arm):
    run = meta["run"] + "-" + name + "-" + arm.lower()
    path = work / name / arm
    path.mkdir(parents=True)
    allocation = stack.age(run) if arm == "B2" else oxbuild.scratch(run, "graph")
    with allocation as store:
        phases = ["load"]
        # A separate process can execute either read mode on the same closed
        # store, with no fixture tables and no preceding full-store inspection.
        if name == "d0":
            phases.extend(["targeted", "batch"])
        phases.append("resume")
        if name in ("d0", "extra"):
            phases.append("erased")
        independent = {}
        for phase in phases:
            request = path / (phase + "-input.json")
            payload = dict(suite=name, policy=data["policy"], queries=data["queries"])
            if phase == "load":
                payload["tables"] = data["tables"]
            request.write_bytes(encode(payload))
            dest = path / (phase + ".json")
            stack.execute(run, arm, request, phase, dest, store)
            capacity(meta, f"{name}-{arm}-{phase}")
            if phase == "load":
                doc = read(dest)
                check_graph(doc, data, reference, arm)
                if name == "d0":
                    check_probes(doc, out, arm)
                    plans = doc["targeted"]["plans"]
                    require(set(plans) == {"proof", "paths"}, "missing native plans")
                    pg.save(out / f"{arm}-targeted.json", plans)
                    size = stack.footprint(run, arm, store)
            elif phase in ("targeted", "batch"):
                measured = read(dest)
                require(
                    encode(measured["answers"]) == encode(reference),
                    f"{arm} {phase} isolated",
                )
                independent[phase] = dict(
                    answers_sha256=digest(measured["answers"]),
                    elapsed_us=measured["elapsed_us"],
                    count=len(measured["answers"]),
                )
            elif phase == "resume":
                replay = read(dest)
                for k in ("info", "final", "answers", "probes"):
                    require(
                        encode(doc.get(k)) == encode(replay.get(k)),
                        f"{arm} {name} restart {k}",
                    )
            else:
                erased = read(dest)
                original = (
                    replay["post_erase"] if name == "d0" else replay["erasure"]["after"]
                )
                require(
                    encode(erased) == encode(original), f"{arm} restart after erasure"
                )
                if name == "extra":
                    kg03_checks.verify_pairs(
                        data, reference, replay["erasure"]["log"], erased
                    )
    require(
        not env.docker("volume", "ls", "--filter", "label=io.deszo.run=" + run, "-q"),
        "retained volume",
    )
    require(
        not env.docker("ps", "-aq", "--filter", "label=io.deszo.run=" + run),
        "retained container",
    )
    print(
        name,
        arm,
        len(reference),
        "full answers equal before and after restart",
        flush=True,
    )
    stats = dict(
        version=doc["info"],
        full_answers=len(doc["answers"]),
        answers_sha256=digest(doc["answers"]),
        reopened=len(replay["answers"]),
        reopened_sha256=digest(replay["answers"]),
        k1=doc["k1"],
        final=doc["final"],
        raw={f.name: sha(f.read_bytes()) for f in path.iterdir()},
    )
    require(
        encode(doc["targeted"]["answers"])
        == encode(replay["targeted"]["answers"])
        == encode(reference),
        "targeted answers changed",
    )
    require(
        doc["targeted"]["trace"] == replay["targeted"]["trace"], "changed native trace"
    )
    require(
        all(
            doc["targeted_k1"][key] == value
            for key, value in doc["k1"]["answers"].items()
        ),
        "targeted K1",
    )
    stats["targeted"] = dict(
        k1=doc["targeted_k1"],
        answers_sha256=digest(doc["targeted"]["answers"]),
        reopened_sha256=digest(replay["targeted"]["answers"]),
        trace=doc["targeted"]["trace"],
    )
    stats["diagnostic_us"] = {
        stage: dict(batch=d["batch_us"], targeted=d["targeted"]["elapsed_us"])
        for stage, d in (("load", doc), ("resume", replay))
    }
    if name == "extra":
        stats["multi_source"] = dict(
            log=replay["erasure"]["log"], after=erased, reopened=True
        )
    if name == "d0":
        stats["isolated_reads"] = independent
        stats["closed_store"] = size
        stats["probes"] = doc["probes"]
        stats["operations"] = (
            doc["operations"] | replay["operations"] | {"ERASED": erased["ERASED"]}
        )
        stats["post_erase"] = dict(
            reopened=True,
            answer_sha256=digest(erased["answer"]),
            audit=erased["audit"],
            projection=erased["graph"]["projection"],
        )
        require(
            not (doc["operations"].keys() & replay["operations"].keys()),
            "duplicated operation",
        )
    return stats


def validate_suite(name, data, gold, result, arm, answers):
    if name != "d0":
        _, metrics = temporal.validate(data, gold, [{arm: a} for a in answers])
        return dict(metrics_vs_common_gold=metrics)
    checks = dict(
        answers={arm: answers},
        roundtrip=result["final"]["records"],
        operations=result["operations"],
        replayed_per_arm=result["k1"]["answers"]["count"],
    )
    summary, _ = verify(checks, data, gold, property_arm=arm)
    require(not summary["failures"], f"{arm} D0 verification")
    summary["rejected_mutations"] = check_tampering(checks, data, gold)
    return summary


def run(record):
    run_id = "exp001-kg03-" + uuid.uuid4().hex[:12]
    work = ROOT / "runs/local" / run_id
    out = work / "report"
    out.mkdir(parents=True)
    print(run_id, flush=True)
    meta = dict(
        run=run_id,
        started_utc=now(),
        commit=env.output("git", "rev-parse", "HEAD"),
        working_tree_modified=modified(),
        working_tree_scope="experiments/EXP-001-knowledge-graph",
        sources=sources(),
        mode="KG-03 R01-R04 author correctness",
        independent_run="NOT RUN",
        benchmark="NOT RUN",
        space={},
        suites={},
    )
    try:
        require(
            not record or not meta["working_tree_modified"],
            "commit KG-03 sources before --record",
        )
        meta.update(env.host())
        capacity(meta, "before")
        meta["images"]["neo4j"] = env.docker(
            "image", "inspect", env.image("neo4j"), "--format", "{{.Id}}"
        )
        meta["neo4j"] = dict(
            pin=env.PINS["neo4j"],
            image=env.image("neo4j"),
            jvm=stack.JVM,
            page_cache_mib=stack.PAGE_CACHE_MIB,
            runtime=env.output(
                *env.container(run_id, "version"),
                "--user",
                "neo4j",
                env.image("neo4j"),
                "-ec",
                "cat /etc/os-release; java -version 2>&1; ls /var/lib/neo4j/lib/jackson-*.jar",
            ),
        )
        inventory = env.output(
            *env.container(run_id, "inventory"),
            "--user",
            "neo4j",
            env.image("neo4j"),
            "-ec",
            "cd /var/lib/neo4j; sha256sum LICENSE.txt LICENSES.txt NOTICE.txt lib/*.jar",
        )
        (out / "neo4j-inventory.sha256").write_text(
            inventory + "\n", encoding="utf8", newline="\n"
        )
        meta["pg_image"] = dict(
            pin=env.PINS["postgres"],
            runtime=env.output(
                *env.container(run_id, "pgversion"),
                "--user",
                "postgres",
                env.image("postgres"),
                "-ec",
                "cat /etc/os-release; postgres --version; pg_config --version",
            ),
        )
        meta["limits"] = env.ENV
        data, gold, _ = generate()
        suites = dict(
            d0=(data, gold), extra=adversarial.build(), history=history.build()
        )
        meta["age"] = agebuild.build(run_id)
        capacity(meta, "built")
        references, _ = kg02.postgres(run_id, work, out, meta, suites["history"])
        capacity(meta, "baseline")
        prior = read(PRIOR)["suites"]
        with (out / "cases.jsonl").open("wb") as stream:
            for name, (data, gold) in suites.items():
                reference = references[name]
                previous = prior[name]
                require(
                    digest(data) == previous["input_sha256"]
                    and digest(gold) == previous["bindings_sha256"]
                    and digest(reference)
                    == previous["B1_sha256"]
                    == previous["B4_sha256"],
                    "KG-02 regression",
                )
                stats = meta["suites"][name] = dict(
                    input_sha256=digest(data),
                    bindings_sha256=digest(gold),
                    B1_sha256=digest(reference),
                    B4_prior_sha256=previous["B4_sha256"],
                )
                for arm in ("B2", "B3"):
                    stats[arm] = exercise(meta, work, out, name, data, reference, arm)
                    stats[arm]["summary"] = validate_suite(
                        name,
                        data,
                        gold,
                        stats[arm],
                        arm,
                        read(work / name / arm / "load.json")["answers"],
                    )
                for key in (
                    "k1",
                    "final",
                    "probes",
                    "operations",
                    "post_erase",
                    "multi_source",
                ):
                    require(
                        stats["B2"].get(key) == stats["B3"].get(key),
                        f"{name} {key} graph difference",
                    )
                # Publish each full common answer once, in evaluation order, including repeated queries.
                for g, q, answer in zip(gold, data["queries"], reference, strict=True):
                    row = dict(
                        suite=name,
                        case=g.get("name", g.get("case")),
                        step=g.get("step"),
                        query=q["id"],
                        snapshot=q["snapshot"],
                        answer=answer,
                        sha256=digest(answer),
                    )
                    stream.write(encode(row) + b"\n")
        meta["integrity"] = kg03_checks.writes(
            run_id, work, out, lambda key: capacity(meta, key)
        )
        meta["projection_trial"] = kg03_checks.lag(
            run_id,
            work,
            out,
            suites["d0"][0],
            references["d0"],
            meta["suites"]["d0"]["B2"]["final"],
            lambda key: capacity(meta, key),
        )
        capacity(meta, "after")
        require(
            sources() == meta["sources"]
            and env.output("git", "rev-parse", "HEAD") == meta["commit"]
            and (not record or not modified()),
            "sources changed during run",
        )
        meta["status"] = "PASS"
    except BaseException as error:
        meta.update(status="FAILED", error=str(error))
        raise
    finally:
        meta["ended_utc"] = now()
        pg.save(out / "run.json", meta)
        (out / "SHA256SUMS").write_text(
            "".join(
                f"{sha(f.read_bytes())}  {f.name}\n" for f in sorted(out.iterdir())
            ),
            encoding="ascii",
            newline="\n",
        )
    if record:
        out = shutil.copytree(out, ROOT / "runs" / run_id)
    print(out.relative_to(ROOT), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--record",
        action="store_true",
        help="copy a successful clean-tree run into runs/",
    )
    run(parser.parse_args().record)
