"""Offline checks for the EXP-001 KG-00 protocol and inputs. Python 3.11+."""

import argparse
import csv
import hashlib
import io
import json
import re
import sys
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
STEPS = {"T26": 2, "T33": 3, "T34": 2, "T47": 2, "T49": 2, "T60": 2}
DECISIONS = ("status", "need_search", "dispatch", "b0")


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


def validate(rows, policy, plan, pins):
    protocol = content("PROTOCOL.md").decode()
    ids = re.findall(r"^\| (T[0-9]{2}) \|", protocol, re.M)
    require(ids == [f"T{i:02}" for i in range(1, 61)], "protocol case list changed")
    require("**Revision:** " + plan["protocol_revision"] + " " in protocol, "protocol revision")
    require(
        plan["revision"] == policy["revision"] and plan["status"] == "EXTERNAL_REVIEW_PENDING",
        "candidate revision/status",
    )
    required = {i: STEPS.get(i, 1) for i in ids + [f"E{i:02}" for i in range(1, 33)]}
    seen = set()
    statuses = {status for _, status in policy["priority"]}
    normative = {
        case: status
        for case, status in re.findall(r"^\| (T\d{2}) \| [^|]+ \| ([A-Z_]+)(?=[; ,])", protocol, re.M)
        if status in statuses
    }
    closed = policy["search"]["covered_statuses"]
    require(closed == ["SATISFIED", "EXPLICIT_NEGATIVE"], "knowledge closure")
    for row in rows:
        key = (row["case_id"], row["step"])
        require(None not in row and all(s and s.strip() for s in row.values()), f"empty field {key}")
        require(key not in seen and key[0] in required, f"duplicate/unknown {key}")
        seen.add(key)
        required[key[0]] -= 1
        status, need, dispatch, b0 = (row[k] for k in DECISIONS)
        if key[0] in normative:
            require(status == normative[key[0]], f"protocol status {key}")
        if status == "INVARIANT":
            require((need, dispatch, b0) == ("-", "-", "="), f"operation {key}")
            continue
        require(status in statuses and need == str(status not in closed).lower(), f"closure {key}")
        if need == "false":
            require(dispatch == "NONE", f"closed dispatch {key}")
        else:
            require(
                dispatch
                in (
                    "SEND_A",
                    "SEND_B",
                    "SEND_A2",
                    "HOLD_A",
                    "DEFER_LOCAL",
                    "DEFER_BUDGET",
                    "DEFER_RETRY",
                ),
                f"open dispatch {key}",
            )
        differs = row["reason"] in ("CLASS", "SUBPROPERTY") or key == ("T49", "depth")
        require(b0 == ("MISS" if differs else "="), f"B0 {key}")
    require(not any(required.values()), f"coverage {[k for k, n in required.items() if n]}")
    require({r["status"] for r in rows} == statuses | {"INVARIANT"}, "status coverage")
    require(policy["allowed_rules"] == {"B0": ["R5"], "B1": list(policy["rules"])}, "rule profiles")
    doc = content("kg-00/SEMANTICS.md").decode()
    vector = json.loads(doc.split("~~~json\n")[1].split("\n~~~")[0])
    require(set(vector) == set(policy["assertion_key"]), "assertion fields")
    encoded = json.dumps(vector, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    require(digest(b"exp-001/assertion/v1\0" + encoded) in doc, "assertion hash vector")
    env = plan["environment"]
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
    print(f"OK: T01-T60 + E01-E32, {len(rows) - ops} assessments, {ops} invariants")
    print(f"{plan['status']} / benchmark NOT RUN")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, csv.Error) as error:
        sys.exit(f"Invalid KG-00 inputs: {error}")
