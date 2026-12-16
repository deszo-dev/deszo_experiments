"""Seal once, then reconstruct and compare every byte offline. No extractor endpoint."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import re
import sys
import time

from prepare import BASE, HERE, V1, assemble, source, check, get, group, dump, sha, put
from bundle import check_groups
from review import audit_initial, resolve
from dispatch import build, probes
from metrics import aggregate, check_doc


VERSION = "ru-facts-v2"
TARGET = BASE / "releases" / VERSION
PUBLIC = HERE.parent / "reports/WKA-01B.csv"


def deny(event, args):
    if event.startswith("socket."):
        raise PermissionError("offline audit")


def private_paths():
    yield from (
        BASE / p
        for p in [
            "freeze.json",
            "selection.json",
            "initial.json",
            "decisions.json",
            "extra.psv",
            "long.psv",
            "canary",
            "generation",
            "aliases",
            "order",
        ]
    )
    for s in "FIL":
        for fn in ("read.json", "second.json", "second.sha256", "method.txt"):
            yield BASE / "blind" / s / fn
    yield from sorted((BASE / "wiki").iterdir())


def validate_v1():
    check(
        sha((V1 / "manifest.json").read_bytes())
        == (V1 / "seal.sha256").read_text("ascii").strip(),
        "v1 seal",
    )
    for name, digest in get(V1 / "manifest.json")["entries"].items():
        check(sha((V1 / name).read_bytes()) == digest, "v1 content")


def families(docs):
    closest = check_groups(docs)
    matches = []
    for d in docs:
        t = group(d["doc"]["representation"]["text"])
        for x in docs:
            if d["split"] == x["split"]:
                continue
            family = x["family"]
            short = re.sub("^(?:укооо|п?ао|зао|ооо)", "", family).removesuffix(
                "компания"
            )
            for name in {short, family}:
                if len(name) >= 5 and name in t:
                    matches.append([d["id"], x["id"], name])
                    check(d["series"] == "L", "unreviewed short name")
    check(
        len({d["doc"]["representation"]["sha256"] for d in docs}) == len(docs),
        "duplicate text",
    )
    return dict(
        max_jaccard=closest,
        matches=matches,
        review="Short-name, brand and investor review. Third-party and minority relationships in L. No cross-part target identity established. No confirmed beneficial-owner isolation.",
        related=get(BASE / "relations.json"),
    )


def compile_release():
    from long_text import reviewed

    validate_v1()
    original = assemble(source() + reviewed())
    review = audit_initial(original)
    docs, excluded = resolve(original, review)
    for d in docs:
        check_doc(d)
    family_check = families(docs)
    keys = {
        k: (BASE / k).read_bytes() for k in ("aliases", "generation", "order", "canary")
    }
    check(
        len(set(keys.values())) == 4 and all(len(x) == 32 for x in keys.values()),
        "separate keys",
    )
    schedule, edges, requests = build(docs, keys)
    agg = aggregate(original, docs, review, schedule, requests)
    mapping = []
    for d in original:
        for j in d["jobs"]:
            mapping.append(
                dict(
                    source=d["doc"]["version_id"],
                    old=j.get("old"),
                    current=j["id"],
                    parent=j.get("parent"),
                    series=j["series"],
                    method=j["method"],
                    status="excluded"
                    if j["id"] in excluded
                    else "pilot"
                    if d["split"] == "dev"
                    else "diagnostic",
                )
            )
        mapping.extend(d["withdrawn"])
    check(len({j["old"] for j in mapping if j.get("old")}) == 532, "v1 lineage")
    attribution = [d["doc"]["source"]["attribution"] for d in docs]
    ids = {d["id"]: d["split"] for d in docs}
    for row in schedule:
        row["access"] = "pilot-dev" if ids[row["version"]] == "dev" else "audit-only"
    data = {"input/" + k + ".json": v for k, v in requests.items()}

    def add(name, value):
        data[name] = dump(value) + b"\n"

    add("dispatcher/schedule.json", schedule)
    add(
        "dispatcher/attribution.json",
        {d["id"]: s for d, s in zip(docs, attribution, strict=True)},
    )
    add("evaluator/records.json", docs)
    add("evaluator/second-and-disputes.json", review)
    add("evaluator/lineage.json", mapping)
    add("evaluator/families.json", family_check)
    add("evaluator/incompatible.json", edges)
    add("evaluator/keys.json", {k: v.hex() for k, v in keys.items()})
    add(
        "evaluator/versions.json",
        dict(
            freeze=get(BASE / "freeze.json"),
            selection=get(BASE / "selection.json"),
            sources={
                p.relative_to(BASE).as_posix(): sha(p.read_bytes())
                for p in [*private_paths(), BASE / "relations.json"]
            },
        ),
    )
    add(
        "evaluator/selection.json",
        [
            dict(
                group=g["group"],
                tasks=g["tasks"],
                whole=g["whole"],
                selected=g["selected"],
                before=g["full_bytes"],
                after=g["kept_bytes"],
            )
            for g in schedule
        ],
    )
    data["evaluator/aggregates.csv"] = agg
    meta = dict(
        release=VERSION,
        status="PILOT ONLY",
        access="development only",
        documents=len(docs),
        tasks=sum(len(d["jobs"]) for d in docs),
        links=sum(len(j["evidence"]) for d in docs for j in d["jobs"]),
        blind=len(review),
        excluded=len(excluded),
        sets=len(schedule),
        edges=len(edges),
        calls=len(requests),
        size=sum(map(len, requests.values())),
        max_bytes=max(map(len, requests.values())),
        reasons=dict(Counter(e["reason"] for e in edges)),
        closest=family_check["max_jaccard"],
    )
    return data, meta


def inventory(folder):
    check(not any(p.is_symlink() for p in folder.rglob("*")), "symlink")
    return {
        p.relative_to(folder).as_posix(): sha(p.read_bytes())
        for p in folder.rglob("*")
        if p.is_file()
    }


def create(folder, data, meta):
    folder.mkdir(parents=True, exist_ok=False)
    for name, payload in data.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(payload)
    put(
        folder / "manifest.json",
        dict(
            meta=meta,
            created=datetime.now(timezone.utc).isoformat(),
            files=inventory(folder),
        ),
    )
    with (folder / "seal.sha256").open("xb") as file:
        file.write((sha((folder / "manifest.json").read_bytes()) + "\n").encode())


def validate(folder, data, meta):
    seal = (folder / "seal.sha256").read_bytes()
    path = folder / "manifest.json"
    check(seal == (sha(path.read_bytes()) + "\n").encode(), "seal")
    m = get(path)
    actual = inventory(folder)
    check(
        set(actual) == set(data) | {"manifest.json", "seal.sha256"},
        "extra or missing files",
    )
    check(m["meta"] == meta and set(m["files"]) == set(data), "package drift")
    for name, raw in data.items():
        check(sha(raw) == m["files"][name] == actual[name], "byte mismatch")
    return {
        path: (folder / path).read_bytes() for path in data if path.startswith("input/")
    }


def schemas(folder, inputs):
    from jsonschema import Draft202012Validator

    def check_all(path, items):
        schema = get(HERE / path)
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema)
        for item in items:
            check(validator.is_valid(item), "schema " + path)

    records = get(folder / "evaluator/records.json")
    check_all("evaluator.schema.json", (j for d in records for j in d["jobs"]))
    import json

    check_all("schema.json", (json.loads(data) for data in inputs.values()))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--new", action="store_true", help="one-time on preparation machine"
    )
    opt = parser.parse_args()
    sys.addaudithook(deny)
    start = time.monotonic()
    if opt.new:
        check(not TARGET.exists() and not PUBLIC.exists(), "version already issued")
    data, meta = compile_release()
    assembled = time.monotonic()
    if opt.new:
        create(TARGET, data, meta)
    inputs = validate(TARGET, data, meta)
    schemas(TARGET, inputs)
    print(meta, flush=True)
    validated = time.monotonic()
    probes(inputs)
    if opt.new:
        with PUBLIC.open("xb") as stream:
            stream.write(data["evaluator/aggregates.csv"])
    check(PUBLIC.read_bytes() == data["evaluator/aggregates.csv"], "aggregate mismatch")
    print(
        "Offline replay OK. Seconds (assembly, disk, one-shot readers, total)",
        [
            round(t, 3)
            for t in (
                assembled - start,
                validated - assembled,
                time.monotonic() - validated,
                time.monotonic() - start,
            )
        ],
    )


if __name__ == "__main__":
    main()
