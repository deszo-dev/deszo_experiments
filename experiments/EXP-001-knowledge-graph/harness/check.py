"""D0 verifier. This module and the answer bindings never enter the Rust runtime."""

import csv
import json
from collections import Counter
from datetime import datetime
from math import sqrt
from statistics import NormalDist

from jsonschema import Draft202012Validator
from fixtures.generate import ROOT, P, encode, sha, predicate, reuse_key, fingerprint


def require(ok, why):
    if not ok:
        raise ValueError(why)


def digest(obj):
    return sha(encode(obj))


def rate(x, n):
    if not n:
        return {"x": x, "n": 0, "rate": None, "wilson95": None}
    z = NormalDist().inv_cdf(0.975)
    center = x + z * z / 2
    offset = z * sqrt(x * (1 - x / n) + z * z / 4)
    return {
        "x": x,
        "n": n,
        "rate": round(x / n, 6),
        "wilson95": [round((center + k * offset) / (n + z * z), 6) for k in (-1, 1)],
    }


def metrics(pairs):
    matrix = Counter((row["status"], a["status"]) for row, a in pairs)
    gold = sum(r["need_search"] == "false" for r, _ in pairs)
    answered = sum(not a["need_search"] for _, a in pairs)
    correct = sum(
        not a["need_search"]
        and a["status"] == r["status"]
        and r["need_search"] == "false"
        for r, a in pairs
    )
    unsafe = sum(not a["need_search"] and r["need_search"] == "true" for r, a in pairs)
    required = [
        (r["dispatch"][5:], a) for r, a in pairs if r["dispatch"].startswith("SEND_")
    ]
    suppressed = sum(
        not any(x["part"] == part and x["action"] == "SEND" for x in a["parts"])
        for part, a in required
    )
    return {
        "status": rate(sum(n for (x, y), n in matrix.items() if x == y), len(pairs)),
        "confusion": [[x, y, n] for (x, y), n in sorted(matrix.items())],
        "precision": rate(correct, answered),
        "recall": rate(correct, gold),
        "false_closure": rate(unsafe, len(pairs) - gold),
        "unsafe_suppression": rate(suppressed, len(required)),
        "positive_recall": rate(
            matrix["SATISFIED", "SATISFIED"],
            sum(r["status"] == "SATISFIED" for r, _ in pairs),
        ),
    }


def proof_chain(link, index, q):
    o = index["observations"][link["observation"]]
    a = index["assertions"][o["assertion"]]
    b = a["body"]
    e = index["evidence"][o["evidence"]]
    v = index["versions"][e["version"]]
    s = index["sources"][v["source"]]
    require(q["catalog"] is None or s["catalog"] == q["catalog"], "catalog source")
    require(
        link
        == dict(
            assertion=a["id"],
            observation=o["id"],
            evidence=e["id"],
            source_version=v["id"],
            source=s["id"],
            origin=s["origin"],
            polarity=b["polarity"],
            object=b["object"],
            quantifier=b["quantifier"],
        ),
        "proof lineage",
    )
    require(
        a["at"] <= q["snapshot"]
        and o["at"] <= q["snapshot"]
        and b["subject_id"] == q["subject_id"]
        and b["access_scope"] == s["access"] == q["access"]
        and b["qualifiers"]["scope"] == q["scope"]
        and b["modality"] == P["default_modality"]
        and o["trust"] in P["evidence"]["admissible"],
        "proof scope or trust",
    )
    require(
        not any(
            ev["assertion"] == a["id"]
            and ev["at"] <= q["snapshot"]
            and ev["access"] == q["access"]
            and (ev["kind"] == "retracted" or ev["effective"] <= q["as_of"])
            for ev in index["events"].values()
        ),
        "inactive assertion",
    )
    require(
        a["id"] == sha(P["assertion_namespace"].encode() + b"\0" + encode(b)),
        "assertion hash",
    )
    require(
        o["id"] == digest(["D0", o["check_id"], a["id"], e["id"]]), "observation hash"
    )
    raw = v["content"].encode()
    start, end = e["locator"]
    require(
        0 <= start < end <= len(raw)
        and sha(raw) == v["sha256"]
        and sha(raw[start:end]) == e["sha256"],
        "bad fragment",
    )
    require(
        v["id"] == digest([s["id"], v["sha256"]])
        and e["id"] == digest([v["id"], [start, end], e["sha256"]]),
        "source key",
    )
    return b


def proofs(a, g, q, index, miss):
    expected = [] if miss else g["observations"]
    require(sorted(x["observation"] for x in a["proof"]) == expected, "observation IDs")
    bodies = [proof_chain(link, index, q) for link in a["proof"]]
    if bodies:
        require(
            len({x["origin"] for x in a["proof"]}) >= q["minimum"],
            "independent origins",
        )
    if a["status"] == "CONFLICT":
        require(
            {b["polarity"] for b in bodies} == {"negative", "positive"},
            "missing conflict side",
        )
    cert = index["certificates"].get(g.get("certificate"))
    require(a["certificate"] == cert, "certificate")
    if cert:
        require(
            cert["subject"] == q["subject_id"]
            and cert["catalog"] == q["catalog"]
            and cert["checked"] == cert["expected"]
            and not cert["errors"]
            and cert["version"] == q["versions"][q["catalog"]]
            and cert["access"] == q["access"],
            "certificate scope",
        )
    path = [r["id"] for r in a["edges"]]
    require(path in ([[]] if miss else g["paths"] or [[]]), "proof path")
    rules = set()
    for edge in a["edges"]:
        r = index["relations"][edge["id"]]
        require(
            r["access"] == q["access"]
            and r["at"] <= q["snapshot"]
            and r["state"] == "approved"
            and r["version"] == edge["version"],
            "ineligible edge",
        )
        rules.add(
            {"instance_of": "R2", "subclass_of": "R1", "subproperty_of": "R4"}[
                r["kind"]
            ]
        )
    if (
        "R2" in rules
        and q["target"]["kind"] == "concept_ref"
        and any(b["polarity"] == "positive" for b in bodies)
    ):
        rules.add("R3")
    if a["fact_reason"] == "UNIT_EQ":
        rules.add("R5")
    require(a["rules"] == [{"id": r, "version": 1} for r in sorted(rules)], "rule set")


# Expected part-level causes for the mixed scopes where the top-level code is insufficient.
MIXED = {
    "T14": {"A": "REUSE_ATTEMPT", "B": "NO_MATCH"},
    "T50": {"A1": "REUSE_ATTEMPT", "A2": "INCOMPLETE_ATTEMPT"},
    "E45": {"A1": "REUSE_ATTEMPT", "A2": "VERSION_UNKNOWN"},
    "E48": {"A1": "TTL_EXPIRED", "A2": "REUSE_ATTEMPT"},
}


def actions(a, g, q, index):
    require(
        [x["part"] for x in a["parts"]] == (q["parts"] if a["need_search"] else []),
        "dispatch scope",
    )
    for x in a["parts"]:
        part = x["part"]
        code = a["dispatch"]
        expected = (
            "HOLD"
            if part in g.get("held", [])
            else code if code.startswith("DEFER_") else "SEND"
        )
        require(
            x["action"] == expected
            and x["reason"] == MIXED.get(g["case"], {}).get(part, a["reason"]),
            "part decision",
        )
        attempts = [
            r
            for r in index["attempts"].values()
            if r["subject"] == q["subject_id"]
            and r["access"] == q["access"]
            and r["channel"] == q["channel"]
            and r["part"] == part
            and r["at"] <= q["snapshot"]
            and r["result"] != "FOUND"
        ]
        require(x["attempt"] == (attempts[0]["id"] if attempts else None), "attempt ID")
        if expected != "HOLD":
            continue
        r = attempts[0]
        age = (
            datetime.fromisoformat(P["snapshots"][a["snapshot"]])
            - datetime.fromisoformat(r["finished"])
        ).total_seconds()
        require(
            0 <= age < P["search"]["attempt_ttl_seconds"]
            and r["completed"]
            and r["outcome"] == "NOT_FOUND_WITHIN_SCOPE"
            and r["key"] == reuse_key(q)
            and r["version"]
            and r["version"] == q["versions"][part],
            "unsafe reuse",
        )
        if q["channel"] == "web":
            require(
                r["fingerprint"] == fingerprint(q) and r["bounds"] == [0, 10],
                "web scope",
            )
        else:
            require(part in r["items"], "catalog subset")


def assessment(a, row, g, q, index, arm):
    miss = arm == "B0" and row["b0"] == "MISS"
    check = (
        ("MISSING", True, "SEND_A", "NO_MATCH", "FACT")
        if miss
        else (
            row["status"],
            row["need_search"] == "true",
            row["dispatch"],
            row["reason"],
            row["gap"],
        )
    )
    status, need, dispatch, reason, gap = check
    require((g["case"], g["step"]) == (row["case_id"], row["step"]), "case binding")
    require(
        (a["status"], a["need_search"], a["dispatch"], a["reason"]) == check[:4],
        "decision",
    )
    require(
        a["id"] == digest({k: v for k, v in a.items() if k != "id"}), "result digest"
    )
    require(
        a["requirement"] == g["id"] == q["id"]
        and a["subject"] == q["subject_id"]
        and a["snapshot"] == f"K{q['snapshot']}"
        and a["as_of"] == q["as_of"]
        and a["access"] == q["access"]
        and a["policy"] == P["revision"]
        and a["ruleset"] == P["ruleset"]
        and a["ontology"] == P["ontology"]
        and a["fallback"] == g.get("fallback", False),
        "context",
    )
    fact_reason = reason
    if status == "MISSING" and reason != "DIMENSION":
        fact_reason = "NO_MATCH"
    if status == "PARTIAL" and reason == "BUDGET":
        fact_reason = "COUNT_GAP"
    require(a["fact_reason"] == fact_reason, "fact reason")
    expected_gap = (
        None
        if gap == "-"
        else dict(
            kind={"ONE_PRODUCT": "COUNT_DEFICIT", "PRODUCT_Y": "MISSING_MEMBERS"}.get(
                gap, gap
            ),
            subject=q["subject_id"],
            predicate=predicate(q["predicate_id"], q["predicate_version"]),
            target=q["target"],
            scope=q["scope"],
            deficit=g.get("deficit", 0),
            missing=g.get("missing", []),
            reason=fact_reason,
        )
    )
    require(a["gap"] == expected_gap, "gap details")
    proofs(a, g, q, index, miss)
    actions(a, g, q, index)


def operations(results, rows, index, first):
    require(set(results) == {r["reason"] for r in rows}, "operation set")
    one = [1, 1, 1, 1, 1]
    path = [
        next(
            x["id"]
            for x in index["assertions"].values()
            if x["body"]["subject_id"] == f"company:C{n}"
            and x["body"]["predicate_id"] == "supplies"
        )
        for n in (110, 111)
    ]
    expected = {
        "REJECT_RULE": {"rejected": ["cycle", "unbounded"]},
        "IDEMPOTENT": {"imports": 100, "delta": one, "collision_rejected": True},
        "NEW_EVIDENCE": [1, 2, 2, 2, 2],
        "DISTINCT_KEYS": [4] * 5,
        "NEW_VERSION": [1, 2, 2, 2, 1],
        "VERSIONED": {"old": first["id"], "new": "MISSING"},
        "PATH_ONLY": {"path": path, "direct": False},
        "ATOMIC_REPLAY": {"before": 0, "after": one},
        "CONCURRENT_REPLAY": {"after_race": one, "after_check": [1, 2, 1, 1, 1]},
        "ARCHIVE_JOIN": {
            "archive": "archive@1",
            "snapshot": "K1",
            "candidates": ["company:C1"],
            "proof": first["proof"],
            "assessment": first["id"],
        },
        "REVOKED": {
            "acl_equivalence_checks": 6,
            "denied": ["proof", "cache", "counts", "write", "audit"],
        },
        "ERASED": {"audited": True, "cached": 0, "proofs": 0, "reopened": "MISSING"},
    }
    for k, val in expected.items():
        require(results[k] == val, k)
    research = results["NEW_RESEARCH"]
    require(
        len(set(research["manifests"])) == 2
        and research["shared_result"] == first["id"],
        "research manifest",
    )


def verify(doc, data, bindings):
    index = {
        name: {r["id"]: r for r in table} for name, table in data["tables"].items()
    }
    with (ROOT / "kg-00/oracle.tsv").open(encoding="utf8") as source:
        rows = list(csv.DictReader(source, delimiter="\t"))
    decisions = [r for r in rows if r["status"] != "INVARIANT"]
    ops = [r for r in rows if r["status"] == "INVARIANT"]
    expected = {
        name: {
            "count": len(table),
            "sha256": digest(sorted(table, key=lambda r: r["id"])),
        }
        for name, table in data["tables"].items()
    }
    require(expected == doc["roundtrip"], "round-trip")
    require(
        doc["replayed_per_arm"] == sum(q["snapshot"] == 1 for q in data["queries"]),
        "K1 replay count",
    )
    require(set(doc["answers"]) == {"B0", "B1"}, "arms")
    operations(doc["operations"], ops, index, doc["answers"]["B1"][0])
    schema = json.loads((ROOT / "schemas/assessment.schema.json").read_bytes())
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(
        schema, format_checker=Draft202012Validator.FORMAT_CHECKER
    )
    results = {}
    failures = []
    cases = []
    for arm, answers in doc["answers"].items():
        previous = {}
        for a, row, g, q in zip(
            answers, decisions, bindings, data["queries"], strict=True
        ):
            label = "/".join([arm, g["case"], g["step"]])
            errors = list(validator.iter_errors(a))
            if errors:
                raise ValueError(label + " " + errors[0].message)
            try:
                assessment(a, row, g, q, index, arm)
                require(previous.setdefault(q["id"], a) == a, "repeatability")
            except (KeyError, IndexError, ValueError) as error:
                failures.append({"case": label, "error": str(error)})
            cases.append(
                {
                    "case": label,
                    "id": a["id"],
                    "status": a["status"],
                    "dispatch": a["dispatch"],
                    "reason": a["reason"],
                    "need_search": a["need_search"],
                    "gold_status": row["status"],
                }
            )
        results[arm] = metrics(list(zip(decisions, answers, strict=True)))
    for row in ops:
        cases.append(
            {
                "case": "/".join(["common", row["case_id"], row["step"]]),
                "operation": row["reason"],
            }
        )
    summary = {
        "failures": failures,
        "metrics_vs_common_gold": results,
        "mandatory_cases": len(
            {r["case_id"] for r in rows if r["case_id"].startswith("T")}
        ),
        "additional_cases": len(
            {r["case_id"] for r in rows if r["case_id"].startswith("E")}
        ),
        "assessment_steps_per_arm": len(decisions),
        "shared_operations": len(ops),
        "roundtrip_records": sum(x["count"] for x in expected.values()),
        "replayed_per_arm": doc["replayed_per_arm"],
    }
    return summary, cases
