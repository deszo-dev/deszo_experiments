"""KG02-R01..R03. Replay the same write set on two fresh, isolated stores."""

import json

from fixtures import integrity
from fixtures.generate import ROOT, check_schema, encode, sha
from harness import isolated, oxbuild, oxigraph
from harness.check import digest, proof_chain, require

CONTROL = ROOT / "runs/exp001-kg02-8c6043e894e2"
READER = dict(count=2, public_exact=True, private_returned=False, same_as_absent=True)


def control(data):
    meta = json.loads((CONTROL / "run.json").read_bytes())
    require(meta["input_sha256"] == digest(data), "integrity input changed")
    docs = {}
    for arm, expected in (("B1", (10, 10)), ("B4", (21, 30))):
        raw = (CONTROL / f"{arm}.json").read_bytes()
        require(sha(raw) == meta[arm]["report_sha256"], "control report changed")
        doc = docs[arm] = json.loads(raw)
        for group, total, accepted in zip(
            ("R01", "R02"), (21, 32), expected, strict=True
        ):
            rows = [r for r in doc["writes"] if r["case"].startswith(group + "/")]
            require(
                len(rows) == total and sum(r["accepted"] for r in rows) == accepted,
                f"{arm} {group} control",
            )
        require(
            doc["before"] == READER
            and doc["after"]["count"] == 4
            and doc["after"]["private_returned"],
            f"{arm} R03 control",
        )
    return docs


def verify(data, docs, out):
    old = control(data)
    seed = data["seed"]
    idx = {t: {r["id"]: r for r in rows} for t, rows in seed["tables"].items()}
    result = dict(control=CONTROL.name, input_sha256=digest(data))
    for arm, doc in docs.items():
        answer = doc["valid"]
        check_schema("assessment", answer)
        require(
            answer == old[arm]["valid"] and doc["research"] == old[arm]["research"],
            f"{arm} valid materializations changed",
        )
        require(
            answer["status"] == "SATISFIED" and len(answer["proof"]) == 2,
            f"{arm} positive control",
        )
        for link in answer["proof"]:
            proof_chain(link, idx, seed["queries"][0])
        require(
            doc["before"] == doc["after"] == READER and doc["private_write_denied"],
            f"{arm} visibility changed",
        )
        result[arm] = dict(
            before=doc["before"],
            after=doc["after"],
            private_write_denied=doc["private_write_denied"],
            valid_answer=answer["id"],
            valid_research=doc["research"]["id"],
            response_sha256=digest(doc),
        )

    # Compare identities and content hashes as well as outcomes. Dropping a case
    # or substituting a different row must not look like a successful rejection.
    records = []
    seen = set()
    counts = {"R01": 0, "R02": 0, "cache": 0}
    previous = {arm: {r["case"]: r for r in doc["writes"]} for arm, doc in old.items()}
    for b1, b4 in zip(docs["B1"]["writes"], docs["B4"]["writes"], strict=True):
        key = {k: b1[k] for k in ("case", "table", "record", "sha256")}
        name = key["case"]
        require(name not in seen, f"duplicate {name}")
        seen.add(name)
        row = dict(key)
        for arm, current in (("B1", b1), ("B4", b4)):
            prior = previous[arm].pop(name, None)
            require(
                (prior is None) == name.startswith("cache/"), f"unknown probe {name}"
            )
            for item in (current, prior) if prior else (current,):
                require(
                    all(item[k] == v for k, v in key.items()), f"changed probe {name}"
                )
            require(current["accepted"] is False, f"{arm} accepted {name}")
            row[arm] = dict(
                accepted_before=prior["accepted"] if prior else None,
                accepted_after=False,
                reason=current["reason"],
            )
        counts[name.split("/")[0]] += 1
        records.append(row)
    require(
        not any(previous.values()) and counts == {"R01": 21, "R02": 32, "cache": 6},
        "incomplete integrity suite",
    )
    path = out / "integrity.jsonl"
    path.write_bytes(b"".join(encode(row) + b"\n" for row in records))
    result.update(rejected_per_adapter=counts, cases_sha256=sha(path.read_bytes()))
    return result


def run(run_id, work, out, before):
    work.mkdir()
    data = integrity.build()
    payload = work / "input.json"
    payload.write_bytes(encode(data))
    space = dict(before=before)
    isolated.execute(run_id, work / "B1.json", space, payload, mode="integrity")
    docs = {"B1": json.loads((work / "B1.json").read_bytes())}
    with oxbuild.scratch(run_id, "integrity") as volume:
        docs["B4"] = oxigraph.phase(
            run_id, volume, "integrity", "integrity", payload, work / "B4.json"
        )
    isolated.check_space(before, isolated.resources())
    result = verify(data, docs, out)
    print(
        "Integrity OK B1/B4: 21 references, 32 proofs and 6 cache errors rejected each, reader checks passed",
        flush=True,
    )
    return result
