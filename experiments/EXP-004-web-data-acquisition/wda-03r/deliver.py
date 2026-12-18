"""Release one projection per unique address. Never consult lab judgements."""

from pathlib import Path
import sys
from local import OLD, check, encode, jsonl, load, lines
from reader import export, fetch

STORES = ("A", "open0", "B1", "C1")


def package():
    candidates = []
    locations = {}
    attempts = []
    blocks = []
    events = lines(OLD / "events.jsonl")
    for stage in STORES:
        base = Path("results") / stage
        batch = list(export(base))
        check(
            jsonl(batch) == (base / "candidates.jsonl").read_bytes(),
            "runtime_export " + stage,
        )
        registry = load(base / "catalog.json")
        for key, e in registry.items():
            check(key not in locations, "duplicate_address")
            r, _, proof = fetch(base, key, registry)
            p = r["representation"]
            locations[key] = dict(store=base.as_posix(), **e)
            for b in r["blocks"]:
                blocks.append(
                    dict(
                        address=key + "#" + b["id"],
                        range=b["range"],
                        kind=b["kind"],
                        status=p["status"],
                        losses=p["losses"],
                        level="representation_only",
                        section=b["section"],
                        version=r["version_id"],
                    )
                )
        for job in lines(base / "attempts.jsonl"):
            attempts.append(
                dict(
                    store=base.as_posix(),
                    **{
                        k: job[k]
                        for k in [
                            "id",
                            "kind",
                            "engine",
                            "addresses",
                            "address",
                            "reason",
                            "version",
                            "phase",
                            "cpu_us",
                            "wall_us",
                            "job_peak",
                            "temp_peak",
                            "raw_bytes",
                            "record_bytes",
                            "input_bytes",
                            "candidate_bytes",
                        ]
                        if k in job
                    },
                )
            )
        candidates.extend(batch)
    for item in load("bridge/provenance.json")["unavailable"]:
        attempts.append(dict(store="bridge", origin="historical", addresses=[], **item))
    # Separate the revocation fixture from actual source access changes.
    target = next(k for k, v in locations.items() if v["id"] == "O1-digital")
    events.append(
        dict(
            type="access_revoked",
            scope="disposable_test_only",
            document_id=target.split("/")[0],
            version=target.split("/")[1],
            evidence="checks/controls.json",
        )
    )
    check(
        len(candidates) == len(set(v["address"] for v in candidates)),
        "duplicate_candidate",
    )
    for v in candidates:
        check(
            set(v) == set(load("candidate.schema.json")["required"]), "candidate_schema"
        )
        check(v["address"].split("#")[0] in locations, "candidate_address")
    return {
        "candidates.jsonl": jsonl(candidates),
        "locations.json": encode(locations) + b"\n",
        "attempts.jsonl": jsonl(attempts),
        "blocks.jsonl": jsonl(blocks),
        "events.jsonl": jsonl(events),
    }


def release(write=False):
    data = package()
    for ref, blob in data.items():
        if write:
            Path(ref).write_bytes(blob)
        else:
            check(Path(ref).read_bytes() == blob, "handoff " + ref)
    return {k: len(lines(k)) if k.endswith(".jsonl") else len(load(k)) for k in data}


if __name__ == "__main__":
    print(release("--write" in sys.argv))
