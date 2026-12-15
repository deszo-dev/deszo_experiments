"""Reconstruct a complete answer from review bindings, then audit the full P1 result."""

import json

from jsonschema import Draft202012Validator

from corpus import DESIGN, P, ROOT, VERSION, encode, require
from harness.check import digest, proofs
from harness.knowledge_oracle import eligible_attempt, evidence_link

SCHEMA = json.loads((ROOT / "schemas/assessment.schema.json").read_bytes())
VALIDATOR = Draft202012Validator(
    SCHEMA, format_checker=Draft202012Validator.FORMAT_CHECKER
)
STATUSES = SCHEMA["properties"]["status"]["enum"]
FIELDS = {
    "case_id",
    "status",
    "fact_reason",
    "gap",
    "missing",
    "deficit",
    "proof",
    "edges",
    "rules",
    "need_search",
    "dispatch",
    "reason",
    "parts",
    "rationale",
}


def indexed(case):
    require(case["dataset_version"] == VERSION, "dataset revision")
    tables = case["tables"]
    ids = {k: {r["id"]: r for r in rows} for k, rows in tables.items()}
    require(all(len(ids[k]) == len(rows) for k, rows in tables.items()), "duplicate ID")
    require(
        all(r["scope"] == VERSION for r in tables["relations"]), "D1 relation scope"
    )
    return ids


def binding(case, label):
    """Check the review file format. Allow disagreements, including incorrect predictions."""
    require(
        label.keys() == FIELDS and label["case_id"] == case["case_id"], "review fields"
    )
    require(
        type(label["need_search"]) is bool and label["status"] in STATUSES, "status"
    )
    require(type(label["deficit"]) is int and label["deficit"] >= 0, "deficit")
    require(
        isinstance(label["rationale"], str) and label["rationale"].strip(), "rationale"
    )
    for k in ("fact_reason", "dispatch", "reason"):
        require(isinstance(label[k], str) and label[k], k)
    for k in ("proof", "edges", "rules", "missing"):
        items = label[k]
        require(
            isinstance(items, list)
            and all(isinstance(v, str) for v in items)
            and len(items) == len(set(items)),
            k,
        )
    ids = indexed(case)
    checks = {o["check_id"] for o in case["tables"]["observations"]}
    require(set(label["proof"]) <= checks, "unknown check ID")
    require(set(label["edges"]) <= ids["relations"].keys(), "unknown path")
    require(set(label["rules"]) <= P["rules"].keys(), "unknown rule")
    require(isinstance(label["parts"], list), "parts")
    for part in label["parts"]:
        require(
            part.keys() == {"action", "part", "reason", "attempt"}
            and part["part"] in case["query"]["parts"]
            and (part["attempt"] is None or part["attempt"] in ids["attempts"]),
            "attempt",
        )
    return label | {k: sorted(label[k]) for k in ("proof", "rules", "missing")}


def nonliteral(label):
    return label["status"] in DESIGN["gold_covered"] and bool(
        set(label["rules"]) - {"R5"}
    )


def expected(case, label, arm):
    """Adjudicated bindings plus immutable question and document provenance."""
    require(arm in ("B0", "B1"), "arm")
    q, ix = case["query"], indexed(case)
    if arm == "B0" and nonliteral(label):
        # P1 §8. The exact arm keeps the common conflict guard. In these
        # inferred closure cases there are no prior attempts and one source.
        require(
            q["parts"] == ["A"] and not ix["attempts"] and q["budget"] > 0,
            "unsupported B0 miss",
        )
        label = dict(
            status="MISSING",
            fact_reason="NO_MATCH",
            reason="NO_MATCH",
            need_search=True,
            dispatch="SEND_A",
            gap="FACT",
            missing=[],
            deficit=0,
            proof=[],
            edges=[],
            rules=[],
            parts=[dict(part="A", action="SEND", reason="NO_MATCH", attempt=None)],
        )
    gap = None
    if label["gap"]:
        gap = dict(
            kind=label["gap"],
            subject=q["subject_id"],
            scope=q["scope"],
            predicate=f"{q['predicate_id']}@{q['predicate_version']}",
            target=q["target"],
            missing=label["missing"],
            deficit=label["deficit"],
            reason=label["fact_reason"],
        )
    observations = {obs["check_id"]: obs for obs in ix["observations"].values()}
    require(len(observations) == len(ix["observations"]), "nonunique check")
    links = []
    for check in label["proof"]:
        o = observations[check]
        a, e = ix["assertions"][o["assertion"]], ix["evidence"][o["evidence"]]
        v = ix["versions"][e["version"]]
        links.append(evidence_link(a, o, e, v, ix["sources"][v["source"]]))
    result = {
        k: label[k]
        for k in ("status", "fact_reason", "reason", "need_search", "dispatch", "parts")
    }
    result.update(
        requirement=q["id"],
        subject=q["subject_id"],
        snapshot=f"K{q['snapshot']}",
        as_of=q["as_of"],
        access=q["access"],
        policy=P["revision"],
        ontology=P["ontology"],
        ruleset=P["ruleset"],
        certificate=None,
        fallback=False,
        gap=gap,
        proof=links,
        edges=[dict(id=v, version=1) for v in label["edges"]],
        rules=[dict(id=v, version=1) for v in sorted(label["rules"])],
    )
    return result | {"id": digest(result)}


def verify(case, result, gold):
    """Verify provenance and reasoning independently, including the exact list of actions."""
    errors = list(VALIDATOR.iter_errors(result))
    require(not errors, errors[0].message if errors else "")
    body = {k: v for k, v in result.items() if k != "id"}
    require(digest(body) == result["id"], "assessment hash")
    status = result["status"]
    covered = status in DESIGN["gold_covered"]
    require(
        covered == (not result["need_search"]) == (result["gap"] is None)
        and covered == (result["dispatch"] == "NONE"),
        "closure",
    )
    require(
        bool(result["proof"]) == (covered or status in ("CONFLICT", "PARTIAL")),
        "proof required",
    )
    q, ix = case["query"], indexed(case)
    # The shared independent path verifier checks the literal D0 scope.
    # D1 scope is checked above, then mapped in a local copy only.
    ix["relations"] = {k: r | {"scope": "D0"} for k, r in ix["relations"].items()}
    g = dict(
        observations=sorted(x["observation"] for x in gold["proof"]),
        paths=[[e["id"] for e in gold["edges"]]],
    )
    proofs(result, g, q, ix, miss=False)
    for link in result["proof"]:
        for table, key in (
            ("observations", "observation"),
            ("assertions", "assertion"),
        ):
            require(
                ix[table][link[key]]["recorded_at"]
                <= P["snapshots"][result["snapshot"]],
                "late write",
            )
    if q["coverage"] == "known_set":
        missing = sorted(
            set(q["required"]) - {x["object"]["id"] for x in result["proof"]}
        )
        require(
            missing == sorted((result["gap"] or {}).get("missing", []))
            and bool(missing) != covered,
            "member set",
        )
    require(
        [x["part"] for x in result["parts"]] == ([] if covered else q["parts"]), "parts"
    )
    for action in result["parts"]:
        if action["attempt"] is not None:
            row = ix["attempts"][action["attempt"]]
            require(
                row["access"] == q["access"]
                and row["subject"] == q["subject_id"]
                and row["at"] <= q["snapshot"]
                and row["part"] == action["part"],
                "attempt scope",
            )
        if action["action"] == "HOLD":
            require(
                action["attempt"]
                and eligible_attempt(
                    ix["attempts"][action["attempt"]],
                    q,
                    P["snapshots"][result["snapshot"]],
                ),
                "unsafe suppression",
            )
    # Observation order can differ without changing proof support. The ordered
    # edge path is unique in this profile and the result's own hash was checked.
    for k in body:
        actual, wanted = body[k], gold[k]
        if k == "proof":
            actual, wanted = sorted(actual, key=encode), sorted(wanted, key=encode)
        require(encode(actual) == encode(wanted), f"assessment field {k}")
