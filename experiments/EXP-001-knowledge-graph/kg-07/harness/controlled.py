"""Public synthetic source ledger and explicit failure injections for gate B."""

from common import digest, PRIVATE, read, require, sha
from independent import verify
from record import validate, publish
from replay import trajectories, PIN
from source import synthetic, extract, approve_proposal, timeline, EMPTY
from live import stamp


def signed(schema, **data):
    row = dict(schema=schema + "/1", **data)
    return validate(dict(id=digest(row), **row))


def trace(step, raw, slot, failure=None):
    require(failure in (None, "fetch", "llm"), "unsupported injection")
    q = slot["q"]
    attempt = slot["write"]["attempts"][0]
    req = signed(
        "SearchRequest",
        research_id=slot["research_id"],
        requirement_id=slot["requirement"],
        gap_id=digest([slot["requirement"], "evidence"]),
        source="A",
        channel="web",
        provider="controlled/1",
        model=None,
        strategy="controlled/1",
        query=q["query"],
        parameters=dict(fingerprint=attempt["fingerprint"]),
        language=q["language"],
        region="RU",
        ranking="default",
        bounds=[0, 10],
        parts=q["parts"],
        as_of=q["as_of"],
        requested_at=attempt["started"],
        budget=dict(search=1, fetch=2, paid=0),
    )
    url = "fixture://" + raw["origin"]
    status = raw["status"]
    hit = status == "FOUND"
    response = signed(
        "SearchResponseReceipt",
        request_id=req["id"],
        received_at=attempt["finished"],
        status=status,
        bounds=[0, 10],
        version=raw["version"],
        version_state="CHANGED" if raw["version"] == "v2" else "UNCHANGED",
        etag=None,
        response_sha256=slot["receipt"],
        complete=raw["complete"],
        items=[dict(url=url, rank=1)] if hit else [],
        usage=dict(search=1),
        price=0,
        error=status if status not in (EMPTY, "FOUND") else None,
    )
    record = dict(
        request=req,
        response=response,
        fetch=None,
        proposal=None,
        admitted=False,
        error=response["error"],
        stale=None,
        assertion=None,
        observation=None,
    )
    if not hit:
        require(slot["write"].keys() == {"attempts"}, "non-hit cannot supply facts")
        return record
    w = slot["write"]
    failed = failure == "fetch"
    doc = raw["document"]
    v = w["versions"][0]
    require(v["sha256"] == sha(doc.encode()), "document drift")
    record["fetch"] = signed(
        "FetchReceipt",
        request_id=req["id"],
        url=url,
        canonical_url=url,
        redirects=[],
        final_url=None if failed else url,
        content_sha256=None if failed else v["sha256"],
        fetched_at=v["fetched_at"],
        published_at=None,
        status="FAILED" if failed else "OK",
        retention="controlled synthetic",
        local_bytes=None if failed else "documents.json#" + v["sha256"],
    )
    if failure:
        record["error"] = failure.upper() + "_FAILED"
        return record
    claim = extract(doc)
    approve_proposal(step, doc, claim)
    record["proposal"] = signed(
        "ExtractionProposal",
        document_id=v["id"],
        origin=raw["origin"],
        subject=claim["subject"],
        claim=doc,
        canonical=claim,
        uncertainties=[],
        evidence=w["evidence"][0],
        reason="exact controlled grammar and independent chain check",
        language="ru",
        extractor="grammar/1",
        decision="ACCEPTED",
        reviewer="independent.py/1",
    )
    record.update(
        admitted=True,
        assertion=w["assertions"][0]["id"],
        observation=w["observations"][0]["id"],
        stale=(stamp(q["as_of"]) - stamp(claim["date"])).days >= 90,
    )
    return record


def audit(folder):
    items, receipts = synthetic()
    manifest = read(folder / "plan.json")
    require(
        not manifest["live"]
        and manifest["items"] == digest(items)
        and manifest["receipts"] == digest(receipts),
        "smoke pins",
    )
    summary = {}
    results = {}
    for job, spec, observed in trajectories(folder):
        name = job["arm"] if job["profile"] == "observed" else job["profile"]
        summary[name] = verify(spec, observed)
        results[name] = observed
        if name == "A0":
            require(spec == dict(timeline(items, receipts), arm="A0"), "input profile")
    require(
        set(summary) == {"A0", "A1", "A2", "A3", "A4", "A3-no-attempts", "missing"},
        "smoke coverage",
    )
    spec = timeline(items, receipts)
    materials = []
    writes = []
    for i, (s, r, slot, event) in enumerate(
        zip(items, receipts, spec["steps"], results["A0"][:-1], strict=True)
    ):
        rec = trace(s, r, slot)
        row = event["record"]
        require(row["delivery"]["id"] == slot["receipt"], "unsent material")
        writes.append(validate(dict(schema="WriteReceipt/1", **row["delivery"])))
        if rec["stale"]:
            require(row["after"]["status"] == "STALE", "stale fact admitted")
        materials.append(rec)
    for kind in ("fetch", "llm"):
        result = trace(items[0], receipts[0], spec["steps"][0], kind)
        require(
            not result["admitted"] and not result["proposal"] and result["error"],
            "injection",
        )
    cases = {}
    for name, events in results.items():
        cases[name] = dict(
            decisions=events[-1]["decisions"],
            records=events[-1]["records"],
            response_history=events[-1]["historical"],
            deliveries=events[-1]["deliveries"],
        )
    for n in (1, 2):
        ix = next(
            i
            for i, s in enumerate(items)
            if s["group"] == "stricter" and s["cohort"] == n
        )
        # The later control search may have returned a second, independent witness.
        require(
            results["A3"][ix]["record"]["after"]["status"] == "INSUFFICIENT_EVIDENCE",
            "same origin counted twice",
        )
    for event in results["A1"][:-1]:
        prior = event["record"]["prior"]
        if prior["dispatch"] == "HOLD_A":
            require(
                prior["need_search"] and not prior["proof"], "negative result as fact"
            )
    require(
        summary["missing"]["missing_responses"] == 1
        and summary["missing"]["deliveries"] == 0,
        "missing",
    )
    return (
        dict(
            checks=summary,
            transcripts=cases,
            proposals=sum(x["admitted"] for x in materials),
            stale=sum(bool(x["stale"]) for x in materials),
            injections=["fetch", "llm"],
            partial_privilege_revokes=5,
            late_entity_sqlstate="23514",
            same_origin=2,
            duplicate_deliveries=sum(x["deliveries"] for x in summary.values()),
        ),
        materials,
        writes,
    )


def publish_control():
    folder = PRIVATE / "smoke-8034acfd981c"
    checks, materials, writes = audit(folder)
    docs = {
        r["proposal"]["evidence"]["sha256"]: r["proposal"]["claim"]
        for r in materials
        if r["proposal"]
    }
    plan = read(folder / "plan.json")
    return publish(
        "B",
        folder.name,
        "PASS_CONTROLLED",
        plan["started"],
        dict(plan=plan, raw=read(folder / "resources.json")["output_sha256"]),
        {
            "checks.json": checks,
            "sources.json": materials,
            "documents.json": docs,
            "writes.json": writes,
        },
        paths=PIN
        + [
            "kg-07/harness/controlled.py",
            "kg-07/harness/independent.py",
            "harness/knowledge_oracle.py",
        ],
        snapshots=("K1", "K221"),
        requirements=plan["items"],
        receipts={"ledger": digest(materials), "writes": digest(writes)},
        decisions=checks["checks"],
        cleanup="temporary PostgreSQL volume and containers removed",
    )


if __name__ == "__main__":
    publish_control()
