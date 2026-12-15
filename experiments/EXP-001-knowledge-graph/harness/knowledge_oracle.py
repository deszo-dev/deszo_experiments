"""Independent Python proof and dispatch checks for the controlled P1 fixtures."""

from datetime import datetime
from fixtures.generate import P, encode, sha, request, ref
from harness.check import require


def seconds(value):
    return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())


def eligible_attempt(a, q, now):
    fields = (
        "subject_id",
        "predicate_id",
        "predicate_version",
        "scope",
        "target",
        "as_of",
        "access",
        "minimum",
        "coverage",
        "threshold",
        "required",
        "historical",
        "catalog",
    )
    expected = {k: q[k] for k in fields}
    expected.update(
        policy=P["revision"],
        ontology=P["ontology"],
        rules=P["ruleset"],
        modality=P["default_modality"],
        polarity="positive",
    )
    return (
        a["channel"] == q["channel"] == "web"
        and a["part"] == a["source"] == "A"
        and a["subject"] == q["subject_id"]
        and a["key"] == expected
        and a["access"] == q["access"] == P["access_scope"]
        and a["at"] <= q["snapshot"]
        and a["fingerprint"]
        == sha(
            encode(["web:v1", q["query"], q["language"], "RU", "default", "rank:v1"])
        )
        and a["bounds"] == [0, 10]
        and a["completed"] is True
        and a["result"] == a["outcome"] == "NOT_FOUND_WITHIN_SCOPE"
        and a["error"] is None
        and 0
        <= seconds(now) - seconds(a["finished"])
        < P["search"]["attempt_ttl_seconds"]
        and a["version"] is not None
        and a["version"] == q["versions"]["A"]
    )


def evidence_link(assertion, obs, evidence, version, source):
    b = assertion["body"]
    raw = version["content"].encode()
    lo, hi = evidence["locator"]
    require(
        0 <= lo < hi <= len(raw)
        and sha(raw) == version["sha256"]
        and sha(raw[lo:hi]) == evidence["sha256"]
        and sha(P["assertion_namespace"].encode() + b"\0" + encode(b))
        == assertion["id"]
        == obs["assertion"]
        and sha(encode(["D0", obs["check_id"], obs["assertion"], obs["evidence"]]))
        == obs["id"]
        and sha(encode([version["id"], [lo, hi], evidence["sha256"]]))
        == evidence["id"]
        == obs["evidence"]
        and sha(encode([source["id"], version["sha256"]]))
        == version["id"]
        == evidence["version"]
        and version["source"] == source["id"]
        and source["origin"] is not None,
        "broken proof chain",
    )
    return dict(
        assertion=assertion["id"],
        observation=obs["id"],
        evidence=evidence["id"],
        source_version=version["id"],
        source=source["id"],
        origin=source["origin"],
        object=b["object"],
        polarity=b["polarity"],
        quantifier=b["quantifier"],
    )


def index_chunk(rows, witnesses, selected=None):
    # Only D2, fixed point in time. All relevant facts have open validity bounds.
    tables = {
        k: {r["id"]: r for r in rows[k]}
        for k in ("assertions", "evidence", "versions", "sources")
    }
    snapshot = P["snapshots"]["K2"]
    revoked = {
        r["assertion"]
        for r in rows["events"]
        if r["kind"] == "retracted" and r["at"] <= 2
    }
    for obs in rows["observations"]:
        a = tables["assertions"][obs["assertion"]]
        b = a["body"]
        subject = b["subject_id"]
        if b["qualifiers"]["scope"] != P["default_scope"] or (
            selected is not None and subject not in selected
        ):
            continue
        e = tables["evidence"][obs["evidence"]]
        v = tables["versions"][e["version"]]
        src = tables["sources"][v["source"]]
        t = obs["observed_as_of"]
        if not (
            b["predicate_id"] == "uses_software"
            and b["predicate_version"] == 1
            and b["modality"] == P["default_modality"]
            and b["access_scope"] == src["access"] == P["access_scope"]
        ):
            continue
        if (
            b["valid_time"] != {"from": None, "to": None}
            or a["id"] in revoked
            or max(a["at"], obs["at"]) > 2
            or max(a["recorded_at"], obs["recorded_at"]) > snapshot
            or obs["trust"] not in P["evidence"]["admissible"]
            or t["precision"] == "unknown"
            or not seconds(P["as_of"]) - 86400 * P["max_age_days_inclusive"]
            <= seconds(t["from"])
            < seconds(t["to"])
            <= seconds(P["as_of"]) + 1
        ):
            continue
        w = evidence_link(a, obs, e, v, src)
        witnesses[obs["id"]] = (subject, sha(encode(w)))
    for a in rows["attempts"]:
        q = request(int(a["subject"].split(":C")[1]), "class:level16", snapshot=2)
        require(eligible_attempt(a, q, snapshot), "ineligible fixture attempt")
        witnesses["hold/" + a["subject"]] = (a["subject"], a["id"])


DECISIONS = {
    "SATISFIED": ("CLASS", None),
    "MISSING": ("NO_MATCH", "FACT"),
    "STALE": ("EXPIRED_OBSERVATION", "FRESH_EVIDENCE"),
    "CONFLICT": ("CLASS_CONFLICT", "RESOLUTION"),
    "INSUFFICIENT_EVIDENCE": ("ORIGINS", "INDEPENDENT_ORIGIN"),
    "EXACT": ("EXACT", None),
}


def decision(q, state, proof, edges, rules, hold=None, reason=None, attempt=None):
    fact_reason, gap = DECISIONS[state]
    need = gap is not None
    why = reason or ("REUSE_ATTEMPT" if hold else fact_reason)
    a = dict(
        requirement=q["id"],
        subject=q["subject_id"],
        snapshot=f"K{q['snapshot']}",
        as_of=q["as_of"],
        access=q["access"],
        policy=P["revision"],
        ontology=P["ontology"],
        ruleset=P["ruleset"],
        status="SATISFIED" if state == "EXACT" else state,
        fact_reason=fact_reason,
        reason=why,
        need_search=need,
        dispatch=("HOLD_A" if hold else "SEND_A") if need else "NONE",
        parts=(
            [
                dict(
                    part="A",
                    action="HOLD" if hold else "SEND",
                    reason=why,
                    attempt=hold or attempt,
                )
            ]
            if need
            else []
        ),
        proof=proof,
        edges=[dict(id=v, version=1) for v in edges],
        rules=[dict(id=v, version=1) for v in rules],
        certificate=None,
        fallback=False,
        gap=(
            dict(
                kind=gap,
                subject=q["subject_id"],
                predicate=f"{q['predicate_id']}@{q['predicate_version']}",
                target=q["target"],
                scope=q["scope"],
                missing=[],
                deficit=0,
                reason=fact_reason,
            )
            if need
            else None
        ),
    )
    a["id"] = sha(encode(a))
    return a


def verify_d2(key, a, g, witnesses):
    q = request(int(g["subject"].split(":C")[1]), "class:level16", snapshot=2)
    require(sha(encode(q)) == key, "D2 request identity")
    q["id"] = key
    state = g["status"]
    depth = g["depth"]
    path = []
    rules = []
    proof = a["proof"]
    expected = []
    if state in ("SATISFIED", "CONFLICT"):
        path = [g.get("leaf", f"d2-leaf-{depth}")] + [
            f"d2-step-{i}" for i in range(17 - depth, 16)
        ]
        rules = (["R1"] if depth > 1 else []) + ["R2", "R3"]
        expected = [("positive", "exact", ref(g.get("root", f"software:d{depth}")))]
        if state == "CONFLICT":
            expected.append(("negative", "none", q["target"]))
    require(
        len(proof) == len(expected)
        and len({w["assertion"] for w in proof}) == len(proof),
        "distinct proof count",
    )
    for w, signature in zip(proof, expected, strict=True):
        require(
            witnesses.get(w["observation"]) == (g["subject"], sha(encode(w))),
            "broken proof chain",
        )
        require(
            (w["polarity"], w["quantifier"], w["object"]) == signature,
            "wrong proof polarity or object",
        )
    hold = (
        witnesses.get("hold/" + g["subject"], (None, None))[1]
        if state != "SATISFIED"
        else None
    )
    expected = decision(q, state, proof, path, rules, hold)
    require(encode(a) == encode(expected), f"D2 decision mismatch for {g['subject']}")
