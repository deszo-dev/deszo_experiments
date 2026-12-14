"""Run B4 in fresh offline processes on one persistent volume per suite."""

import json
import subprocess

from fixtures.generate import encode, sha
from harness import isolated as env, oxbuild
from harness.check import digest, require


def phase(run, volume, suite, mode, payload, dest, *, binary=None):
    require(
        (suite in {"d0", "extra", "history"} and mode in {"load", "resume", "audit"})
        or (mode, suite) in {("crash", "d0"), ("integrity", "integrity")},
        "phase",
    )
    argv = oxbuild.base(run, mode, volume) + [
        "-i",
        "--user",
        "65534:65534",
        "--tmpfs",
        "/stage:rw,exec,nosuid,nodev,size=112m,mode=1777",
        "-e",
        "KG_EPHEMERAL=D0",
        env.image("rust"),
        "-ec",
        env.check_limits("embedded")
        + "tar -C /stage -xf -; chmod 500 /stage/kg-oxigraph; exec /stage/kg-oxigraph "
        + mode
        + " "
        + suite
        + " < /stage/input.json",
    ]
    try:
        oxbuild.send(
            argv,
            [(binary or oxbuild.BINARY, "kg-oxigraph"), (payload, "input.json")],
            dest,
        )
    except subprocess.CalledProcessError as error:
        if mode == "crash" and error.returncode == 54:
            return {"exit": 54}
        raise
    require(mode != "crash", "crash injection did not terminate")
    return json.loads(dest.read_bytes())


def table_hashes(tables):
    return {
        name: dict(count=len(rows), sha256=digest(sorted(rows, key=lambda r: r["id"])))
        for name, rows in tables.items()
    }


def survivors(tables, sources):
    # Rebuild the expected canonical tables independently of the SPARQL deletes.
    kept = dict(tables)

    def drop(name, key, deleted):
        kept[name] = [r for r in tables[name] if r[key] not in deleted]
        return {r["id"] for r in tables[name] if r[key] in deleted}

    require(drop("sources", "id", sources) == sources, "unknown erased source")
    versions = drop("versions", "source", sources)
    evidence = drop("evidence", "version", versions)
    obs = drop("observations", "evidence", evidence)
    affected = {r["assertion"] for r in tables["observations"] if r["id"] in obs}
    removed = affected - {r["assertion"] for r in kept["observations"]}
    drop("assertions", "id", removed)
    kept["events"] = [
        row
        for row in tables["events"]
        if row["assertion"] not in removed and row["replacement"] not in removed
    ]
    return kept


def deleted(suite, data, doc, log, audit):
    answers = doc["answers"]["B4"]
    if suite == "d0":
        sid = answers[0]["proof"][0]["source"]
        require(
            log == [dict(source=sid, dependent_manifests=2, dependent_cache=1)],
            "D0 deletion",
        )
        doc["operations"]["ERASED"] = audit["erasure"]
    else:
        pairs = [
            (q, a)
            for q, a in zip(data["queries"], answers, strict=True)
            if q["minimum"] == 2
        ]
        require(len(pairs) == 4, "pair probes")
        for i, ((q, a), entry, result) in enumerate(
            zip(pairs, log, audit["erasure"], strict=True)
        ):
            witness = a["proof"][1 - i % 2]
            require(
                entry
                == dict(
                    source=a["proof"][i % 2]["source"],
                    survivor=witness["source"],
                    requirement=q["id"],
                    deleted_index=i % 2,
                ),
                "unexpected erased source",
            )
            require(
                result
                == dict(
                    requirement=q["id"],
                    reopened="INSUFFICIENT_EVIDENCE",
                    surviving_proof=[witness],
                ),
                "surviving proof",
            )
    kept = survivors(data["tables"], {r["source"] for r in log})
    require(
        audit["roundtrip"] == table_hashes(kept), "erased or unrelated data mismatch"
    )


def execute(run, work, suite, data, baseline):
    work.mkdir()
    full = work / "input.json"
    full.write_bytes(encode(data))
    replay = work / "queries.json"
    replay.write_bytes(encode({k: data[k] for k in ["policy", "queries"]}))
    stats = {"space": {}, "raw": {}}

    def checkpoint(label):
        stats["space"][label] = env.resources()
        env.check_space(baseline, stats["space"][label])

    checkpoint("before")
    with oxbuild.scratch(run, suite) as volume:

        def invoke(mode, payload):
            print("B4", suite, mode, flush=True)
            dest = work / (mode + ".json")
            result = phase(run, volume, suite, mode, payload, dest)
            stats["raw"][mode] = sha(dest.read_bytes())
            checkpoint(mode)
            return result

        if suite == "d0":
            stats["crash"] = invoke("crash", full)
        doc = invoke("load", full)
        require(doc["roundtrip"] == table_hashes(data["tables"]), "RDF round-trip")
        require(
            doc["replayed_per_arm"] == sum(q["snapshot"] == 1 for q in data["queries"]),
            "K1 checks",
        )
        resumed = invoke("resume", replay)
        require(resumed["answers"] == doc["answers"], "answers changed after restart")
        require(resumed["roundtrip"] == doc["roundtrip"], "data changed after restart")
        doc["operations"].update(resumed["operations"])
        stats.update(
            store=doc["store"],
            roundtrip=doc["roundtrip"],
            replayed_k1=doc["replayed_per_arm"],
            reopened=len(doc["answers"]["B4"]),
            reopened_sha256=digest(resumed["answers"]["B4"]),
        )
        if suite != "history":
            audit = invoke("audit", replay)
            deleted(suite, data, doc, resumed["deleted"], audit)
            stats.update(
                deletions=resumed["deleted"],
                erasure=audit["erasure"],
                after_erasure=audit["roundtrip"],
            )
    checkpoint("after")
    return doc, stats
