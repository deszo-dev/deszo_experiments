"""Independent KG-07E checks on a new disposable PostgreSQL volume."""

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
import shutil
import subprocess
import sys
import time
import uuid

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
from fixtures import generate as g
from harness import isolated as env, kg05_review as audit, kg05_stack, property_stack
from harness.check import proofs, require, digest
from harness.run import save


def fixture():
    a, b = "tenant:a", "tenant:b"
    seed = g.Corpus()
    g.registry(seed)
    seed.edge("edge-a", g.SW, g.ERP, access=a)
    seed.edge("edge-b", g.OTHER, g.ERP, access=b)
    for scope, product, label in ((a, g.SW, "a"), (b, g.OTHER, "b")):
        seed.fact(1, product, access=scope, label=label)
    mixed = g.Corpus()
    for i, (scope, source) in enumerate(((b, a), (a, b), (a, g.PUBLIC)), 6):
        mixed.fact(i, access=scope, evidence_access=source)
    for k, rows in mixed.rows.items():
        seed.rows[k].extend(rows)

    def pack(n, scope, k):
        d = g.Corpus()
        d.fact(n, access=scope, fetched=g.P["snapshots"][f"K{k}"])
        for key in ("assertions", "observations"):
            d.rows[key][0].update(at=k, recorded_at=g.P["snapshots"][f"K{k}"])
        return d.rows

    queries = [
        g.request(n, obj, access=s, snapshot=k)
        for n, obj, s, k in (
            (1, g.ERP, a, 1),
            (1, g.ERP, b, 1),
            (2, g.SW, a, 1),
            (2, g.SW, a, 2),
            (5, g.SW, b, 1),
            (4, g.SW, b, 2),
            (3, g.SW, b, 1),
        )
    ]
    for q in queries:
        q["id"] = digest(q)
    batch = dict(
        tables=seed.rows,
        queries=queries,
        policy={k: v for k, v in g.P.items() if k != "time_vectors"},
    )
    data = dict(
        batch=batch,
        mixed=mixed.rows,
        race=pack(3, b, 1),
        crash=pack(4, b, 2),
        late=pack(2, a, 2),
        backdated=pack(5, b, 1),
    )
    merged = {
        k: [
            *rows,
            *(
                item
                for name in ("race", "crash", "late", "backdated")
                for item in data[name][k]
            ),
        ]
        for k, rows in seed.rows.items()
    }
    g.check_schema("d0", batch | {"tables": merged})
    g.validate_records(batch | {"tables": merged})
    return data, {k: {row["id"]: row for row in rows} for k, rows in merged.items()}


def compile_probe(run, work):
    stage = work / "source"
    stage.mkdir()
    for p in ("Cargo.toml", "Cargo.lock"):
        shutil.copyfile(ROOT / p, stage / p)
    for p in ("harness/src", "adapters/postgres", "adapters/property"):
        shutil.copytree(ROOT / p, stage / p)
    shutil.copyfile(HERE / "pg.rs", stage / "harness/src/main.rs")
    binary = work / "probe"
    initial = env.resources()
    env.check_space(initial, initial)
    env.build(run, source=stage, dest=binary)
    env.check_space(initial, env.resources())
    return binary


def verify(data, idx, load, recover):
    def check(answer, i, label=None, edge=None):
        g.check_schema("assessment", answer)
        q = data["batch"]["queries"][i]
        require(
            answer["id"] == digest({k: v for k, v in answer.items() if k != "id"}),
            "assessment digest",
        )
        require(
            answer["requirement"] == q["id"]
            and answer["access"] == q["access"]
            and answer["snapshot"] == f"K{q['snapshot']}"
            and answer["subject"] == q["subject_id"],
            "request",
        )
        observations = [
            r["id"] for r in idx["observations"].values() if r["check_id"] == label
        ]
        require(
            len(observations) == int(label is not None), "independent expected evidence"
        )
        proofs(
            answer,
            dict(observations=observations, paths=[[edge]] if edge else [[]]),
            q,
            idx,
            False,
        )
        require(
            answer["status"] == ("SATISFIED" if label else "MISSING")
            and answer["need_search"] == (label is None)
            and answer["dispatch"] == ("NONE" if label else "SEND_A"),
            "decision",
        )

    require(
        load["answers"] == recover["answers"] and recover["active"] == load["acl"][1],
        "persisted K1",
    )
    for n, label in enumerate(("a", "b")):
        check(load["answers"][n], n, label, "edge-" + label)
        acl = load["acl"][n]
        require(
            acl
            == dict(
                visible=load["answers"][n]["id"],
                hidden="MISSING",
                count=1,
                denied=["cache_write", "observation_write", "audit", "foreign_scope"],
                own_only=[
                    "assertions",
                    "observations",
                    "evidence",
                    "versions",
                    "sources",
                    "relations",
                    "cached",
                    "research",
                ],
            ),
            "read restrictions",
        )
    require(load["denied"] == [6, 6] and recover["denied"] == 6, "revocation")
    require(load["late_before"] == recover["late"][0], "late K1 changed")
    check(recover["late"][0], 2)
    check(recover["late"][1], 3, "c2")
    check(recover["replay"], 5, "c4")
    check(recover["concurrent"], 6, "c3")
    require(
        load["race"]
        == dict(
            parallel_writers=2, after_race=[1] * 5, repeats=10, collision_rejected=True
        ),
        "race",
    )
    require(
        load["interrupted"]
        == dict(uncommitted=[1, 1, 1, 1, 0], visible_after_failure=[0] * 5)
        and recover["before_retry"] == [0] * 5
        and recover["after_retry"] == [1] * 5,
        "recovery",
    )
    control = recover["backdated"]
    check(control["before"], 4)
    changed = control["before"] != control["after"]
    check(control["after"], 4, "c5" if changed else None)
    require([row["position"] for row in control["journal"]] == [1, 2], "journal")
    require(
        [r["role"] for r in load["mixed"]] == ["reader_a", "reader_b", "fixture_reader"]
        and all(r["foreign_assertion_visible"] is False for r in load["mixed"]),
        "mixed roles",
    )
    return dict(
        acl_direct="PASS",
        revocation="PASS",
        recovery="PASS",
        concurrent_imports="PASS",
        late_k2="PASS",
        sealed_k1="FAIL" if changed else "PASS",
        foreign_id_via_observation="FAIL"
        if any(r["foreign_id_visible_via_observation"] for r in load["mixed"])
        else "PASS",
    )


def source_hashes():
    return {p.name: g.sha(p.read_bytes()) for p in (HERE / "pg.rs", Path(__file__))}


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def run():
    name = "exp001-kg07e-" + uuid.uuid4().hex[:12]
    work = ROOT / "runs/local" / name
    work.mkdir(parents=True)
    out = work / "report"
    out.mkdir()
    print(name, flush=True)
    data, idx = fixture()
    request = work / "input.json"
    request.write_bytes(g.encode(data))
    meta = dict(
        run=name,
        phase="KG-07E extended PostgreSQL tests",
        started_utc=utc(),
        commit=env.output("git", "rev-parse", "HEAD"),
        dirty=bool(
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
        ),
        sources=audit.sources(),
        probe=source_hashes(),
        input_sha256=digest(data),
        host=env.host(),
        environment=env.ENV,
        space={"before": env.resources()},
        status="ERROR",
        containers={},
    )
    audit.verify_sources(meta)

    def snapshot(phase):
        meta["space"][phase] = env.resources()
        env.check_space(meta["space"]["before"], meta["space"][phase])

    def invoke(cid, phase):
        require(
            env.docker(
                "ps",
                "-q",
                "--no-trunc",
                "--filter",
                "id=" + cid,
                "--filter",
                "label=io.deszo.run=" + name,
            )
            == cid,
            "not our database",
        )
        meta["containers"][phase] = cid
        dest = out / (phase + ".json")
        env.rust(
            name,
            phase,
            f"chmod 500 probe; exec ./probe {phase} < input.json",
            [(binary, "probe"), (request, "input.json")],
            dest,
            "container:" + cid,
        )
        snapshot(phase)
        return json.loads(dest.read_bytes())

    try:
        snapshot("preflight")
        binary = compile_probe(name, work)
        meta["binary_sha256"] = g.sha(binary.read_bytes())
        with kg05_stack.store(name, "B1") as mounts:
            with property_stack.postgres(name, mounts, "load") as cid:
                first = invoke(cid, "load")
                # Stop only this run's postmaster, immediately, without checkpoint.
                env.docker(
                    "exec",
                    cid,
                    "pg_ctl",
                    "-D",
                    "/var/lib/postgresql/data/d0",
                    "-W",
                    "-m",
                    "immediate",
                    "stop",
                )
                for _ in range(80):
                    if not env.docker("ps", "-aq", "--filter", "id=" + cid):
                        break
                    time.sleep(0.25)
                require(
                    not env.docker("ps", "-aq", "--filter", "id=" + cid),
                    "postmaster did not exit",
                )
            with property_stack.postgres(name, mounts, "recover") as cid:
                logs = subprocess.check_output(
                    [*env.DOCKER, "logs", cid],
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf8",
                )
                meta["recovery_log"] = [
                    line
                    for line in logs.splitlines()
                    if any(
                        s in line
                        for s in (
                            "interrupted",
                            "automatic recovery",
                            "redo starts",
                            "redo done",
                            "ready to accept",
                        )
                    )
                ]
                final = invoke(cid, "recover")
                require(
                    "automatic recovery" in logs and "redo done" in logs,
                    "missing WAL recovery",
                )
        snapshot("after")
        require(
            not env.docker("ps", "-aq", "--filter", "label=io.deszo.run=" + name)
            and not env.docker(
                "volume", "ls", "-q", "--filter", "label=io.deszo.run=" + name
            ),
            "cleanup",
        )
        meta["cleanup"] = "PASS"
        meta["checks"] = verify(data, idx, first, final)
        meta["status"] = "FAIL" if "FAIL" in meta["checks"].values() else "PASS"
        print(name, meta["checks"], flush=True)
    except Exception as exc:
        meta["error"] = str(exc)
        raise
    finally:
        meta["ended_utc"] = utc()
        save(out / "run.json", meta)
        (out / "SHA256SUMS").write_text(
            audit.checksums(out), encoding="ascii", newline="\n"
        )
    review(out)
    return 1 if meta["status"] == "FAIL" else 0


def review(out):
    audit.validate_checksums(out)

    def read(name):
        return json.loads((out / (name + ".json")).read_bytes())

    m = read("run")
    audit.verify_sources(m)
    data, idx = fixture()
    require(
        m["input_sha256"] == digest(data) and m["probe"] == source_hashes(), "inputs"
    )
    checks = verify(data, idx, read("load"), read("recover"))
    status = "FAIL" if "FAIL" in checks.values() else "PASS"
    require(
        m["status"] == status and m["checks"] == checks and m["cleanup"] == "PASS",
        "check summary",
    )
    require(
        len(set(m["containers"].values())) == 2
        and all(
            any(s in line for line in m["recovery_log"])
            for s in ("automatic recovery", "redo done")
        ),
        "restart",
    )
    for snap in m["space"].values():
        env.check_space(m["space"]["before"], snap)
    print(m["run"], "evidence verified, gate", status)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review", type=Path)
    folder = parser.parse_args().review
    if folder:
        review(folder)
    else:
        sys.exit(run())
