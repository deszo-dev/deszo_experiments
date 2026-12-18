"""A. Materialize the input side from the prior immutable parser bundles only."""

import sys
from local import Path, OLD, check, digest, encode, load, name, identity, sha, jsonl
from reader import validate, export

sys.path.append(str(OLD))
from publication import split_sample


def prior():
    files = load(OLD / "sealed.json")
    docs = load(OLD / "manifest.json")
    for ref, h in files.items():
        check(digest(OLD / ref) == h, "prior_hash")
        for i, (entry, pair) in enumerate(load(OLD / ref)):
            if entry["phase"] != "warm":
                continue
            key = entry["id"]
            m = docs[key]
            rec = (
                split_sample(m, pair)
                if key == "sample" and entry["engine"] == "docling"
                else pair["record"]
            )
            data = (OLD / m["ref"]).read_bytes()
            check(sha(data) == m["sha256"] == rec["version_id"], "prior_bytes")
            old_address = name(rec)
            if entry["engine"] == "docling" and any(
                "ocr" not in p for p in rec["pages"]
            ):
                rep = rec["representation"]
                check(rep["settings"]["ocr"] is False, "docling_configuration")
                rep["settings"].update(
                    parent=rep["id"], projection="docling-page-ocr/1"
                )
                for page in rec["pages"]:
                    page["ocr"] = False
                rep["id"] = identity(rec)
            rec["original"]["ref"] = "objects/" + m["sha256"]
            validate(rec, data)
            yield (
                dict(
                    id=key,
                    engine=entry["engine"],
                    run=entry["run"],
                    address=name(rec),
                    legacy=old_address,
                    file=ref,
                    index=i,
                    kind=m["kind"],
                ),
                rec,
                data,
            )


def pack(base, write):
    base = Path(base)
    entries = {}
    attempts = []

    def put(ref, b):
        path = base / ref
        if write:
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(b)
        else:
            check(path.read_bytes() == b, "historical " + ref)

    for log, r, data in prior():
        if log["run"] == 2:
            continue
        key = log["address"]
        blob = encode(r) + b"\n"
        ref = "records/" + sha(blob) + ".json"
        put(ref, blob)
        put(r["original"]["ref"], data)
        entries[key] = dict(
            record=ref,
            sha256=sha(blob),
            id=log["id"],
            engine=log["engine"],
            rights=r["source"]["rights"],
        )
        attempts.append(log)
    put("catalog.json", encode(entries) + b"\n")
    candidates = list(export(base))
    put("candidates.jsonl", jsonl(candidates))
    for a in attempts:
        a["addresses"] = [
            v["address"]
            for v in candidates
            if v["address"].startswith(a["address"] + "#")
        ]
        a["reason"] = None if a["addresses"] else "no_rows"
    put("attempts.jsonl", jsonl(attempts))


if __name__ == "__main__":
    pack("results/A", "--write" in sys.argv)
