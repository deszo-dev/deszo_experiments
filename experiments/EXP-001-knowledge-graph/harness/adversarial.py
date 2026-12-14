"""Run the KG-01 review counterexamples separately from the frozen D0 batch."""

import json
from copy import deepcopy

from jsonschema import Draft202012Validator

from fixtures.adversarial import build
from fixtures.generate import ROOT, encode, sha, second, OLD
from harness import isolated
from harness.check import assessment, digest, metrics, require


def expectation(g, arm):
    e = g[arm]
    gap = {
        "MISSING": "FACT",
        "CONFLICT": "RESOLUTION",
        "PARTIAL": "COUNT_DEFICIT",
        "UNRESOLVED": "COMPLETE_READ" if e["reason"] == "TRUNCATED" else "DATE",
    }.get(e["status"], "-")
    row = dict(
        case_id=g["name"],
        step="K1",
        status=e["status"],
        reason=e["reason"],
        dispatch=e["dispatch"],
        need_search="false" if gap == "-" else "true",
        gap=gap,
        b0="=",
    )
    binding = dict(
        case=g["name"],
        step="K1",
        id=g["id"],
        observations=e["observations"],
        paths=[e["edges"]],
        deficit=e["deficit"],
        held=["A1"] if g["name"] == "R04/mixed" else [],
    )
    return row, binding


def controls(records, index):
    # Keep all the expected proof IDs intact. Tamper with the backing records,
    # so that matching an expected identifier is insufficient to pass.
    def reject(case, table, key, patch):
        a, q, row, g = records[(case, "B1")]
        changed = deepcopy(index)
        changed[table][key].update(patch)
        try:
            assessment(a, row, g, q, changed, "B1")
        except ValueError:
            return
        raise ValueError(f"Verifier accepted {case} {key} {patch}")

    target = "R01/inclusive"
    oid = records[target, "B1"][0]["proof"][0]["observation"]
    reject(target, "observations", oid, {"observed_as_of": second(OLD)})
    reject(
        target,
        "relations",
        "inclusive",
        {"valid_time": {"from": None, "to": second(OLD)}},
    )
    reject(target, "relations", "inclusive", {"dst": "class:root"})
    reject(target, "relations", "inclusive", {"version": 1})
    reject("R01/r4-past", "relations", "r4", {"src": "sells@1"})
    reject("R03/path-16", "relations", "up12", {"src": "class:level1"})
    reject(
        "R04/mixed",
        "attempts",
        records["R04/mixed", "B1"][0]["parts"][0]["attempt"],
        {"source": "B"},
    )

    # A partial miss must count as 1/2, not as one composite source or zero.
    a, _, row, _ = records["R08/multi-send", "B1"]
    for n in range(3):
        answer = deepcopy(a)
        for part in answer["parts"][:n]:
            part["action"] = "HOLD"
        result = metrics([(row, answer)])["unsafe_suppression"]
        require((result["x"], result["n"]) == (n, 2), "composite dispatch denominator")
    return {"rejected_premise_mutations": 7, "dispatch_fraction_checks": 3}


def verify(data, gold, doc):
    schema = json.loads((ROOT / "schemas/assessment.schema.json").read_bytes())
    validator = Draft202012Validator(
        schema, format_checker=Draft202012Validator.FORMAT_CHECKER
    )
    index = {
        name: {r["id"]: r for r in table} for name, table in data["tables"].items()
    }
    records = {}
    cases = []
    for g, q, pair in zip(gold, data["queries"], doc["answers"], strict=True):
        require(set(pair) == {"B0", "B1"}, "missing arm")
        for arm, a in pair.items():
            row, binding = expectation(g, arm)
            validator.validate(a)
            try:
                assessment(a, row, binding, q, index, arm)
            except (ValueError, KeyError, IndexError) as error:
                raise ValueError(f"{g['name']}/{arm}: {error}") from error
            records[g["name"], arm] = (a, q, row, binding)
            cases.append(
                {
                    "case": g["name"],
                    "arm": arm,
                    **{
                        k: a[k]
                        for k in (
                            "id",
                            "status",
                            "reason",
                            "dispatch",
                            "need_search",
                            "edges",
                            "parts",
                            "gap",
                        )
                    },
                    "observations": [x["observation"] for x in a["proof"]],
                }
            )
    require(len(records) == 2 * len(gold), "duplicate counterexample")
    erasures = doc["erasures"]
    pairs = [g for g in gold if g["name"].startswith("R05/")]
    require(len(erasures) == len(pairs) == 4, "erasure coverage")
    for i, (result, g) in enumerate(zip(erasures, pairs, strict=True)):
        arm = f"B{i // 2}"
        witnesses = records[g["name"], arm][0]["proof"]
        require(
            result
            == dict(
                arm=arm,
                deleted_index=i % 2,
                requirement=g["id"],
                survivor=witnesses[1 - i % 2]["source"],
                remaining_sources=1,
                stale_cache=0,
                stale_research=0,
                replayed_stale=0,
                reopened="INSUFFICIENT_EVIDENCE",
            ),
            "incomplete erasure",
        )
    report = {
        "input_sha256": digest(data),
        "bindings_sha256": digest(gold),
        "answers_sha256": digest(doc["answers"]),
        "assessment_steps_per_arm": len(gold),
        "erasures": erasures,
        **controls(records, index),
    }
    return report, cases


def run(run_id, work, out):
    data, gold = build()
    payload = work / "counterexamples.json"
    payload.write_bytes(encode(data))
    raw = work / "adversarial.json"
    space = {"before": isolated.resources()}
    isolated.check_space(space["before"], space["before"])
    isolated.execute(run_id + "-extra", raw, space, payload, mode="adversarial")
    space["after"] = isolated.resources()
    isolated.check_space(space["before"], space["after"])
    report, cases = verify(data, gold, json.loads(raw.read_bytes()))
    report.update(space=space, raw_sha256=sha(raw.read_bytes()))
    (out / "adversarial.jsonl").write_bytes(b"".join(encode(c) + b"\n" for c in cases))
    print(
        "Adversarial OK",
        len(cases),
        "assessments,",
        len(report["erasures"]),
        "erasures,",
        report["rejected_premise_mutations"],
        "rejected premise mutations,",
        report["dispatch_fraction_checks"],
        "dispatch checks",
    )
    return report
