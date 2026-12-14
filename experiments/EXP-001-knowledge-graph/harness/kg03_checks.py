"""KG03-R02..R04. Use the existing KG-01 pairs and KG-02 immutable write identities."""

import json
from fixtures import integrity
from fixtures.generate import ROOT, encode, sha
from harness import (
    integrity as previous,
    property_stack as stack,
    oxbuild,
    oxigraph,
    run as pg,
)
from harness.check import digest, require
from harness.kg02 import read

KG02 = ROOT / "runs/exp001-kg02-fdffcf6d5b35"


def verify_writes(data, docs):
    control = previous.control(data)
    original = read(KG02 / "run.json")["integrity"]
    raw = (KG02 / "integrity.jsonl").read_bytes()
    require(
        digest(data) == original["input_sha256"]
        and sha(raw) == original["cases_sha256"],
        "changed write corpus",
    )
    rows = [json.loads(line) for line in raw.splitlines()]
    require(len({r["case"] for r in rows}) == len(rows) == 59, "integrity coverage")
    for arm in ("B2", "B3"):
        d = docs[arm]
        require(
            d["valid"] == control["B1"]["valid"]
            and d["research"] == control["B1"]["research"]
            and d["unchanged"] is True,
            "valid writes changed or invalid state survived",
        )
        for expected, observed in zip(rows, d["writes"], strict=True):
            require(
                all(
                    expected[k] == observed[k]
                    for k in ("case", "record", "table", "sha256")
                ),
                "probe identity",
            )
            require(
                observed["accepted"] is False and observed["reason"],
                f"{arm} accepted {expected['case']}",
            )
            expected[arm] = {"accepted": False, "reason": observed["reason"]}
    return rows


def writes(run, work, out, capacity):
    data = integrity.build()
    path = work / "integrity"
    path.mkdir()
    request = path / "input.json"
    request.write_bytes(encode(data))
    docs = {}
    for arm in ("B2", "B3"):
        ident = f"{run}-writes-{arm.lower()}"
        dest = path / f"{arm}.json"
        with (
            stack.age(ident) if arm == "B2" else oxbuild.scratch(ident, "graph")
        ) as store:
            stack.execute(ident, arm, request, "integrity", dest, store)
        capacity(f"integrity-{arm}")
        docs[arm] = read(dest)
    records = verify_writes(data, docs)
    (out / "integrity.jsonl").write_bytes(b"".join(encode(r) + b"\n" for r in records))
    print("KG03-R03: B2 and B3 rejected the same 59 writes each", flush=True)
    return dict(
        input_sha256=digest(data),
        rejected_per_adapter=read(KG02 / "run.json")["integrity"][
            "rejected_per_adapter"
        ],
        valid_sha256=digest(docs["B2"]["valid"]),
        research_sha256=digest(docs["B2"]["research"]),
        unchanged=True,
        raw_sha256={k: digest(v) for k, v in docs.items()},
    )


def verify_pairs(data, answers, log, after):
    prior = read(KG02 / "run.json")["suites"]["extra"]
    require(
        prior["deletions"] == log and prior["erasure"] == after["erasure"],
        "changed pair corpus",
    )
    require(after["audit"] == ["erased"] * 4 and len(log) == 4, "erasure count")
    for event, replay in zip(log, after["recomputed"], strict=True):
        require(
            replay["requirement"] == event["requirement"]
            and replay["id"] == digest({k: v for k, v in replay.items() if k != "id"})
            and replay["status"] == "INSUFFICIENT_EVIDENCE"
            and replay["need_search"]
            and not replay["proof"],
            "erased result not recalculated",
        )
    # Independent Python removal model and the same four ordered witnesses as B4.
    expected = oxigraph.survivors(data["tables"], {row["source"] for row in log})
    require(
        after["roundtrip"] == oxigraph.table_hashes(expected),
        "erasure changed unrelated rows",
    )
    pairs = [
        (q, a)
        for q, a in zip(data["queries"], answers, strict=True)
        if q["minimum"] == 2
    ]
    for i, ((q, a), row) in enumerate(zip(pairs, after["erasure"], strict=True)):
        require(
            row["requirement"] == q["id"]
            and log[i]["source"] == a["proof"][i % 2]["source"]
            and log[i]["survivor"] == a["proof"][1 - i % 2]["source"]
            and log[i]["deleted_index"] == i % 2
            and row["surviving_proof"] == [a["proof"][1 - i % 2]],
            "remaining support",
        )


def check_lag(data, reference, first, second, expected):
    lagged = first["lagged"]
    require(
        lagged == first["after_rollback"] == second["reopened"], "lagged state changed"
    )
    fixed = second["recovered"]
    require(
        lagged["state"]
        == dict(journal=2, projection="K1", events_sql=2, events_graph=0, arcs_graph=34)
        and fixed["state"]
        == dict(
            journal=2, projection="K2", events_sql=2, events_graph=2, arcs_graph=35
        ),
        "physical lag",
    )
    wanted = [
        a
        for q, a in zip(data["queries"], reference, strict=True)
        if q["snapshot"] == 2 and q["projection"] is None
    ]
    require(
        fixed["answers"] == wanted and fixed["trace"]["fallback"] == 0,
        "recovery mismatch",
    )
    require(lagged["trace"]["fallback"] == len(wanted) > 0, "canonical route not used")
    for original, actual in zip(wanted, lagged["answers"], strict=True):
        canonical = {k: v for k, v in original.items() if k != "id"} | {
            "fallback": True
        }
        require(actual == canonical | {"id": digest(canonical)}, "stale response")
    require(
        all(
            expected[k] == second["final"][k]
            for k in ("records", "projection", "snapshots")
        ),
        "incomplete rebuild",
    )


def lag(run, work, out, data, reference, expected, capacity):
    path = work / "projection"
    path.mkdir()
    ident = run + "-lag"
    with stack.age(ident) as store:
        for mode in ("lag", "recover"):
            request = path / (mode + "-input.json")
            request.write_bytes(
                encode(
                    data
                    if mode == "lag"
                    else {k: data[k] for k in ("policy", "queries")}
                )
            )
            stack.execute(ident, "B2", request, mode, path / (mode + ".json"), store)
            capacity(mode)
    first, second = read(path / "lag.json"), read(path / "recover.json")
    check_lag(data, reference, first, second, expected)
    pg.save(out / "projection.json", dict(first=first, second=second))
    print(
        "KG03-R04: SQL K2 / graph K1, rollback, restart, catch-up verified", flush=True
    )
    return dict(
        lag=first["lagged"]["state"],
        recovered=second["recovered"]["state"],
        checked=len(first["lagged"]["answers"]),
        reopened=True,
        rollback=True,
    )
