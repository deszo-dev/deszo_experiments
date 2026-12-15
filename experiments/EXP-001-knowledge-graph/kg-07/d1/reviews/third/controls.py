"""Controls on calibration copies only, never on the held-out input."""

from copy import deepcopy
from datetime import datetime, timedelta
import json
from independent import assess, BLIND

cases = [
    json.loads(line) for line in (BLIND / "calibration.jsonl").read_bytes().splitlines()
]


def sample(reason):
    return deepcopy(next(c for c in cases if assess(c)["reason"] == reason))


def expect(case, reason):
    result = assess(case)
    if result["reason"] != reason:
        raise ValueError((result["reason"], reason))


direct = next(
    deepcopy(c)
    for c in cases
    if assess(c)["reason"] == "EXACT" and len(c["tables"]["versions"]) == 1
)
broken = deepcopy(direct)
broken["tables"]["evidence"][0]["locator"][1] -= 1
expect(broken, "BAD_LOCATOR")
private = deepcopy(direct)
private["tables"]["sources"][0]["access"] = "tenant:other"
expect(private, "NO_MATCH")
stale = deepcopy(direct)
when = stale["tables"]["observations"][0]["observed_as_of"]
boundary = datetime.fromisoformat(when["from"]) + timedelta(days=90)
stale["query"]["as_of"] = (boundary + timedelta(seconds=1)).isoformat()
expect(stale, "EXPIRED_OBSERVATION")
stale["query"]["as_of"] = boundary.isoformat()
expect(stale, "EXACT")
mismatch = deepcopy(direct)
mismatch["tables"]["observations"][0]["observed_as_of"].update(
    {"from": "2026-09-02T00:00:00Z", "to": "2026-09-02T00:00:01Z"}
)
expect(mismatch, "TRUST")
for field, value, expected in [
    ("fingerprint", "0" * 64, "QUERY_MISMATCH"),
    ("key", {}, "ATTEMPT_MISMATCH"),
    ("access", "tenant:other", "NO_MATCH"),
    ("finished", "2026-11-24T00:00:00Z", "TTL_EXPIRED"),
]:
    case = sample("REUSE_ATTEMPT")
    case["tables"]["attempts"][0][field] = value
    expect(case, expected)
    if field == "access" and assess(case)["parts"][0]["attempt"] is not None:
        raise ValueError("private attempt identifier")
edge = sample("CLASS")
for relation in edge["tables"]["relations"]:
    relation["state"] = "provisional"
expect(edge, "NO_MATCH")
print("10 calibration controls passed")
