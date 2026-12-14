"""Offline checks for the EXP-001 KG-00 protocol and inputs. Python 3.11+."""

import argparse
import csv
import hashlib
import io
import json
import re
import sys
from calendar import monthrange
from datetime import datetime, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
INPUTS = (
    "PROTOCOL.md",
    "kg-00/ENVIRONMENT.md",
    "kg-00/SEMANTICS.md",
    "kg-00/oracle.tsv",
    "kg-00/plan.json",
    "kg-00/policy.json",
    "kg-00/versions.json",
)
SUMS = "kg-00/SHA256SUMS"
REVISION = "0.1.0"
FIELDS = "case_id step input status need_search dispatch reason b0 proof gap check".split()

# Independent regression constraints for the specification. Never used by a matcher.
# Bare case IDs mean K1. Each named step must occur once, in order within a case.
STEPS = {
    "T24": "validate",
    "T26": "K2 replay",
    "T27": "ingest",
    "T28": "ingest",
    "T30": "ingest",
    "T33": "K1 K2 replay",
    "T34": "K1 K2",
    "T35": "version",
    "T42": "path",
    "T44": "K2",
    "T47": "stricter scope",
    "T49": "timeout depth",
    "T51": "source",
    "T53": "K2",
    "T54": "recovery",
    "T55": "race",
    "T56": "research",
    "T57": "join",
    "T60": "revoke erase",
}
INVARIANTS = "T24 T27 T28 T30 T35 T42 T51 T54 T55 T56 T57 T60".split()
B0_MISSES = "T02 T03 T19 T23 T26/K2 T49/depth E21 E23 E35 E36".split()

# Key by scenario, not by a mutable reason or by the answer from a database.
# An unlisted assessment is a missing fact with no accepted proof.
OBLIGATIONS = {
    ("SATISFIED", "C1_USE@K1", "-"): "T01 T33 T33/replay",
    ("SATISFIED", "POSITIVE", "-"): "T34 E01 E03 E07 E09 E10 E11 E12 E37 E38 E39 E52 E54 E61",
    ("SATISFIED", "POSITIVE+MEMBERSHIP", "-"): "T02 T23 T26/K2 E23 E36",
    ("SATISFIED", "POSITIVE+MEMBERSHIP+SUBCLASS", "-"): "T03 T19",
    ("SATISFIED", "HISTORICAL", "-"): "T08",
    ("SATISFIED", "PUBLIC_POSITIVE", "-"): "T36",
    ("SATISFIED", "POSITIVE+R5", "-"): "T40",
    ("SATISFIED", "PRODUCT_X+PRODUCT_Y", "-"): "E14",
    ("SATISFIED", "POSITIVE+TWO_ORIGINS", "-"): "E16",
    ("SATISFIED", "POSITIVE+R4", "-"): "E21",
    ("SATISFIED", "POSITIVE+CERTIFICATE", "-"): "E32",
    ("CONFLICT", "POSITIVE+R4+NEGATIVE", "RESOLUTION"): "E57 E63",
    ("CONFLICT", "POSITIVE+R4+NONE+MEMBERSHIP", "RESOLUTION"): "E58",
    ("CONFLICT", "POSITIVE+NEGATIVE", "RESOLUTION"): "T09",
    ("CONFLICT", "POSITIVE+NONE+MEMBERSHIP", "RESOLUTION"): "E33 E34",
    ("EXPLICIT_NEGATIVE", "NEGATIVE", "-"): "T10 E59 E60 E62 E64",
    ("EXPLICIT_NEGATIVE", "CERTIFICATE", "-"): "T46",
    ("EXPLICIT_NEGATIVE", "NONE+MEMBERSHIP", "-"): "E35",
    ("EXPLICIT_NEGATIVE", "NONE", "-"): "E40",
    ("PARTIAL", "POSITIVE", "COMPLETENESS"): "T16",
    ("PARTIAL", "TWO_PRODUCTS", "ONE_PRODUCT"): "T45 E31",
    ("PARTIAL", "POSITIVE", "PRODUCT_Y"): "E13",
    ("PARTIAL", "POSITIVE", "ONE_PRODUCT"): "E15",
    ("INSUFFICIENT_EVIDENCE", "-", "INDEPENDENT_ORIGIN"): "T29 T39 E17",
    ("INSUFFICIENT_EVIDENCE", "-", "VALID_EVIDENCE"): "T52 T58",
    ("STALE", "-", "FRESH_EVIDENCE"): "T07 T32 E02 E08 E49 E53",
    ("UNRESOLVED", "-", "DATE"): "T31 E04 E50",
    ("UNRESOLVED", "-", "COMPLETE_READ"): "T49/timeout T49/depth",
    ("UNRESOLVED", "-", "IDENTITY"): "E24",
}
# Dispatch for open gaps defaults to A, except for these covered/deferred parts.
ACTIONS = {
    "HOLD_A": "T11 E27 E44 E55",
    "HOLD_A1": "E46",
    "SEND_B": "T14",
    "SEND_A2": "T50 E45",
    "SEND_A1": "E48",
    "DEFER_BUDGET": "T48 E31",
    "DEFER_LOCAL": "T49/timeout T49/depth E24",
    "DEFER_RETRY": "E25",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def content(name):
    return (ROOT / name).read_bytes().replace(b"\r\n", b"\n")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def checksums():
    return "".join(f"{digest(content(name))}  {name}\n" for name in INPUTS).encode()


def read_table(data):
    return list(csv.DictReader(io.StringIO(data.decode("utf-8-sig")), delimiter="\t", strict=True))


def scenario_text_digest(rows):
    # Bind human descriptions separately from the testable proof/gap and action rules.
    texts = [[r[f] for f in ("case_id", "step", "input", "reason", "check")] for r in rows]
    return digest(json.dumps(texts, ensure_ascii=False, separators=(",", ":")).encode())


def validate_time_vectors(rows, policy):
    """Check the finite set of normalized observation examples, not a general date parser."""
    vectors = policy["time_vectors"]
    require(
        set(vectors) == set("T01 T31 E01 E02 E03 E04 E49 E50 E51 E52 E53 E54".split()), "time examples"
    )
    require(vectors["E01"] == vectors["E52"], "offset normalization")
    statuses = {r["case_id"]: r["status"] for r in rows}
    as_of = datetime.fromisoformat(policy["as_of"])
    lower = as_of - timedelta(days=policy["max_age_days_inclusive"])
    upper = as_of + timedelta(seconds=1)
    for case, value in vectors.items():
        precision = value["precision"]
        require(
            set(value) == {"from", "to", "precision"} and precision in policy["time"]["precision"],
            f"time fields {case}",
        )
        if precision == "unknown":
            require(
                value["from"] is value["to"] is None and statuses[case] == "UNRESOLVED",
                f"unknown {case}",
            )
            continue
        bounds = (value["from"], value["to"])
        require(all(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", t) for t in bounds), f"UTC {case}")
        start, end = map(datetime.fromisoformat, bounds)
        require(start < end, f"empty interval {case}")
        if precision == "second":
            require(end - start == timedelta(seconds=1), f"second {case}")
        elif precision in ("day", "month", "year"):
            require(start == start.replace(hour=0, minute=0, second=0), f"midnight {case}")
            days = 1
            if precision == "month":
                require(start.day == 1, f"month {case}")
                days = monthrange(start.year, start.month)[1]
            if precision == "year":
                require((start.month, start.day) == (1, 1), f"year {case}")
                days = (start.replace(year=start.year + 1) - start).days
            require(end - start == timedelta(days=days), f"calendar interval {case}")
        if end <= lower:
            expected = "STALE"
        elif start >= upper:
            expected = "MISSING"
        elif lower <= start and end <= upper:
            expected = "SATISFIED"
        else:
            expected = "UNRESOLVED"
        require(statuses[case] == expected, f"freshness {case}")


def validate_oracle(rows, policy, plan, protocol):
    ids = re.findall(r"^\| (T[0-9]{2}) \|", protocol, re.M)
    require(ids == [f"T{i:02}" for i in range(1, 61)], "protocol case list changed")
    required = {i: STEPS.get(i, "K1").split() for i in ids + [f"E{i:02}" for i in range(1, 65)]}
    seen = {case: [] for case in required}
    for row in rows:
        require(list(row) == FIELDS and all(s and s.strip() for s in row.values()), "invalid TSV fields")
        case, step = row["case_id"], row["step"]
        require(case in seen and step not in seen[case], f"duplicate/unknown {case}/{step}")
        seen[case].append(step)
    require(seen == required, f"mandatory steps {[k for k in required if seen[k] != required[k]]}")

    statuses = {status for _, status in policy["priority"]}
    normative = {
        case: status
        for case, status in re.findall(r"^\| (T\d{2}) \| [^|]+ \| ([A-Z_]+)(?=[; ,])", protocol, re.M)
        if status in statuses
    }
    closed = policy["search"]["covered_statuses"]
    require(closed == ["SATISFIED", "EXPLICIT_NEGATIVE"], "knowledge closure")
    proofs = {key: value for value, cases in OBLIGATIONS.items() for key in cases.split()}
    actions = {key: value for value, cases in ACTIONS.items() for key in cases.split()}
    for row in rows:
        case, step = row["case_id"], row["step"]
        key = case if step == "K1" else f"{case}/{step}"
        if case in normative:
            require(row["status"] == normative[case], f"protocol status {key}")
        if case in INVARIANTS:
            status, proof, gap = "INVARIANT", "-", "-"
            need = dispatch = "-"
        else:
            status, proof, gap = proofs.get(key, ("MISSING", "-", "FACT"))
            need = str(status not in closed).lower()
            dispatch = "NONE" if status in closed else actions.get(key, "SEND_A")
        require(row["status"] == status, f"status {key}")
        require(row["proof"] == proof, f"proof {key}")
        require(row["gap"] == gap, f"gap {key}")
        require(row["need_search"] == need, f"closure {key}")
        require(row["dispatch"] == dispatch, f"dispatch {key}: expected {dispatch}")
        require(row["b0"] == ("MISS" if key in B0_MISSES else "="), f"B0 {key}")
    require({r["status"] for r in rows} == statuses | {"INVARIANT"}, "status coverage")
    require(
        scenario_text_digest(rows) == plan["oracle_text_sha256"],
        "scenario input, reason or check changed",
    )


def validate(rows, policy, plan, pins):
    protocol = content("PROTOCOL.md").decode()
    require("**Revision:** " + plan["protocol_revision"] + " " in protocol, "protocol revision")
    require(
        plan["revision"] == policy["revision"] == REVISION and plan["status"] == "FROZEN",
        "candidate revision/status",
    )
    validate_oracle(rows, policy, plan, protocol)
    require(
        policy["quantifiers"]
        == {
            "exact": {"target": "value", "polarity": ["positive", "negative"]},
            "exists": {"target": "concept_ref", "polarity": ["positive"]},
            "none": {"target": "concept_ref", "polarity": ["negative"]},
        }
        and "quantifier" in policy["assertion_key"],
        "quantifier domain",
    )
    require(
        policy["conflict_guard"]
        == {
            "all_arms": True,
            "membership": "approved_only",
            "before_closure": True,
            "derived_positive": ["R4"],
        },
        "conflict guard",
    )
    search = policy["search"]
    reuse = search["reuse"]
    require(
        set(reuse["require_equal"])
        == set(
            "subject_id predicate_id predicate_version qualifiers modality polarity object_condition "
            "coverage as_of temporal_policy evidence_policy access_scope ruleset ontology policy_revision".split()
        )
        and search["attempt_ttl_seconds"] == 7 * 86400
        and search["retry_backoff_seconds"] == 3600,
        "search compatibility",
    )
    require(
        reuse["source_version"] == {"UNCHANGED": True, "CHANGED": False, "UNKNOWN": False}
        and reuse["completed_parts_only"] is True
        and reuse["web"] == "EXACT_REQUEST_AND_COVERED_PARTS"
        and reuse["catalog"] == "VERIFIED_SUBSET",
        "search reuse",
    )
    require(
        policy["time"]["bounds"] == "[from,to)"
        and policy["time"]["tick_seconds"] == 1
        and policy["time"]["zone"] == "UTC"
        and policy["time"]["freshness"]
        == {"inside": "FRESH", "before": "STALE", "after": "INAPPLICABLE", "overlap": "UNRESOLVED"}
        and policy["max_age_days_inclusive"] == 90,
        "time window",
    )
    validate_time_vectors(rows, policy)
    require(policy["allowed_rules"] == {"B0": ["R5"], "B1": list(policy["rules"])}, "rule profiles")
    doc = content("kg-00/SEMANTICS.md").decode()
    vector = json.loads(doc.split("~~~json\n")[1].split("\n~~~")[0])
    require(
        set(vector) == set(policy["assertion_key"]) and vector["schema_version"] == policy["schema"],
        "assertion fields",
    )
    encoded = json.dumps(vector, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    require(
        digest(policy["assertion_namespace"].encode() + b"\0" + encoded) in doc, "assertion hash vector"
    )
    env = plan["environment"]
    require(
        {"host_free_memory", "host_free_disk", "guest_free_disk", "docker_vhdx_growth_on_wsl2"}
        <= set(env["storage"]["preflight"]),
        "load preflight",
    )
    for dimension in ("vcpu", "memory_mib"):
        require(
            sum(v[dimension] for v in env["allocation"].values()) == env["stack_limits"][dimension],
            f"budget {dimension}",
        )
    require(env["platform"] == pins["platform"] == "linux/amd64", "platform")
    require(pins["postgres"]["version"].split(".")[0] == str(pins["age"]["postgres_major"]), "PG major")
    for name in ("postgres", "rust", "neo4j", "graphdb"):
        pin = pins[name]
        require(
            pin["version"] in pin["image"]
            and all(re.fullmatch("sha256:[0-9a-f]{64}", pin[k]) for k in ("index", "manifest")),
            f"pin {name}",
        )
    for name, size in (("age", 512), ("oxigraph", 256)):
        require(
            re.fullmatch("[0-9a-f]+", pins[name][f"sha{size}"])
            and len(pins[name][f"sha{size}"]) == size // 4,
            f"archive pin {name}",
        )
    require(
        pins["graphdb"]["status"] == "BLOCKED"
        and pins["graphdb"]["planned_concurrency"] == [plan["trials"]["common_concurrency"]],
        "GraphDB license constraint",
    )


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    manifest = checksums()
    recorded = content(SUMS)
    if recorded != manifest:
        changes = [
            name for name in INPUTS if f"{digest(content(name))}  {name}\n".encode() not in recorded
        ]
        raise ValueError("SHA256SUMS mismatch: " + ", ".join(changes or [SUMS]))
    fingerprint = digest(manifest)
    rows = read_table(content("kg-00/oracle.tsv"))
    policy, plan, pins = (
        json.loads(content("kg-00/" + f + ".json")) for f in ("policy", "plan", "versions")
    )
    validate(rows, policy, plan, pins)
    ops = sum(r["status"] == "INVARIANT" for r in rows)
    print("Manifest SHA-256", fingerprint)
    print(f"OK: T01-T60 + E01-E64, {len(rows) - ops} assessments, {ops} invariants")
    print(f"{plan['status']} / benchmark NOT RUN")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, csv.Error) as error:
        sys.exit(f"Invalid KG-00 inputs: {error}")
