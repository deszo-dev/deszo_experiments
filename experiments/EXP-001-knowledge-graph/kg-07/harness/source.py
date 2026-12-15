"""P1 binding, controlled documents and immutable receipt inputs. No live fetch here."""

from datetime import datetime, timedelta, timezone
import json
import sys
from common import ROOT, KG, PLAN, read, require, sha, digest
from live import schedule, frozen
from intent import requirements

sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(KG))
from fixtures.generate import P, Corpus, request, encode  # noqa: E402

SEED = read(KG / "seed.json")
ARMS = PLAN["comparison"]["arms"] + ["A3-no-attempts"]
ACL = SEED["scope"]
EMPTY = "NOT_FOUND_WITHIN_SCOPE"
DAY = "2026-12-15T00:00:00Z"


def iso(ts):
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def h(obj):
    return sha(encode(obj))


def registry(subjects):
    c = Corpus()
    for name in subjects:
        c.put("entities", name, kind="company", title=name)
    for name in SEED["products"]:
        c.put("entities", name, kind="product", title=name)
    for name in SEED["concepts"]:
        c.put("concepts", name, aliases=[], state="approved", version=1)
    for name in SEED["predicates"]:
        c.put(
            "predicates",
            name + "@1",
            name=name,
            version=1,
            subject="company",
            object="reference",
            qualifiers=["scope"],
        )
    for edge in SEED["edges"]:
        c.edge(*edge, access=ACL)
        c.rows["relations"][-1].update(
            scope="production_department", provenance="O_seed/1"
        )
    return c.rows


def tasks():
    selected = [dict(inn=f"lab-{i:02}") for i in range(20)]
    req = requirements(selected, digest(["lab", "D3-07"]), digest("controlled"))
    for q in req:
        q["subject"] = q["subject"].replace("ru:inn:", "fixture:")
        del q["id"]
        q["id"] = digest(q)
    return schedule(req, list(dict.fromkeys(q["subject"] for q in req)))


def fake(step, index):
    """Synthetic declarations. Evaluator sees only admitted rows, never the labels."""
    r = step["requirement"]
    n = step["cohort"]
    group = step["group"]
    target = r["object_condition"]["value"]
    result = "FOUND"
    version = "v1"
    if group == "repeat" and n in (12, 13):
        version = "v2"
    if group in ("setup", "repeat"):
        if n == 0:
            target = "software:lab-suite"
        elif n < 8:
            target = "software:1c-erp"
        elif n in range(10, 16):
            if version != "v2":
                result = EMPTY
        elif n == 16 and group == "setup":
            result = "FAILED"
        elif n == 17 and group == "setup":
            result = "PARTIAL"
        elif n == 18 and group == "setup":
            result = "CANCELLED"
    if target == "class:metalworking_equipment" and n % 3 == 0:
        target = "machine:cnc-5"
    if group == "disjoint_or_freshness" and n % 2:
        result = EMPTY
    date = (
        "2026-04-05T00:00:00Z"
        if group == "setup" and n == 19
        else "2026-12-13T00:00:00Z"
    )
    if group == "extend" and n % 4 == 0 and target == "class:MES":
        result = EMPTY
    origin = f"lab-origin-{index}"
    if group == "stricter" and n in (1, 2):
        origin = f"lab-origin-{n}"
    data = dict(
        subject=r["subject"],
        predicate=r["predicate"],
        object=target,
        scope=r["qualifiers"]["scope"],
        modality="asserted_actual",
        polarity="positive",
        date=date,
        origin=origin,
    )
    document = "Синтетический документ. " + encode(data).decode()
    return dict(
        status=result,
        version=version,
        available=index + 2,
        document=document if result == "FOUND" else None,
        query=step["term"],
        origin=origin,
        complete=result in (EMPTY, "FOUND"),
    )


def extract(doc):
    prefix = "Синтетический документ. "
    require(doc.startswith(prefix), "unsupported or unreviewed document")
    return json.loads(doc[len(prefix) :])


def approve_proposal(step, raw, proposed):
    """Only an exact match to the controlled source grammar passes the test route."""
    r = step["requirement"]
    require(
        raw == "Синтетический документ. " + encode(proposed).decode(),
        "claim or locator mismatch",
    )
    require(
        proposed["subject"].startswith("fixture:")
        and proposed["subject"] == r["subject"],
        "legal entity",
    )
    require(
        proposed["modality"] == "asserted_actual"
        and proposed["polarity"] == "positive"
        and proposed["scope"] == r["qualifiers"]["scope"]
        and proposed["predicate"] == r["predicate"]
        and proposed["date"] <= r["as_of"]
        and proposed["origin"],
        "unsupported use, time or provenance",
    )
    require(
        proposed["object"] in SEED["concepts"] + SEED["products"], "unchecked object"
    )


def packet(q, step, source, index, finished, started, live):
    k = index + 2
    status = source["status"]
    c = Corpus()
    c.attempt(
        q,
        version=q["versions"]["A"],
        result=status,
        complete=source["complete"],
        access=ACL,
    )
    a = c.rows["attempts"][0]
    a.update(
        id=f"attempt:kg07:{index:04}",
        started=started,
        finished=finished,
        at=k,
        recorded_at=finished,
        cost=None if live else 0,
        access=ACL,
    )
    a["key"]["ontology"] = SEED["version"]
    if status != "FOUND":
        require(not source.get("document"), "document attached to non-hit")
        return {"attempts": [a]}
    require(not live, "human-validated source packet required")
    raw = source["document"]
    claim = extract(raw)
    approve_proposal(step, raw, claim)
    require(source["origin"] == claim["origin"], "unverified origin")
    label = f"kg07-{index:04}"
    c.fact(
        1,
        claim["object"],
        pred=claim["predicate"],
        scope=claim["scope"],
        label=label,
        date=claim["date"],
        origin=claim["origin"],
        text=raw,
        fetched=finished,
        access=ACL,
    )
    assertion = c.rows["assertions"][0]
    assertion["body"]["subject_id"] = q["subject_id"]
    assertion["id"] = sha(
        P["assertion_namespace"].encode() + b"\x00" + encode(assertion["body"])
    )
    o = c.rows["observations"][0]
    o.update(assertion=assertion["id"], method="controlled_grammar@1")
    o["id"] = h(["D0", label, o["assertion"], o["evidence"]])
    for v in [assertion, o]:
        v.update(at=k, recorded_at=finished)
    if index == 0:
        from registry.fixture import lab_edge

        e = lab_edge(arm="A4", step=2, evidence_step=1, access=ACL)
        require(
            claim["object"] == e["src"]
            and e["dst"] == "class:ERP"
            and e["state"] == "approved",
            "basis",
        )
        c.rows["relations"] = [dict(e, recorded_at=finished)]
    return {name: v for name, v in c.rows.items() if v}


def bind(r, term, seq, version, old):
    obj = r["object_condition"]["value"]
    require(
        r["acl"] == ACL
        and r["policy"] == "P1/0.1.0"
        and r["modality"] == "asserted_actual"
        and r["polarity"] == "positive"
        and r["coverage"] == "exists"
        and r["max_age_days"] == 90
        and r["evidence"] == "direct_verified"
        and r["source_plan"] == ["web:official:v1"],
        "unsupported contract",
    )
    q = request(
        1,
        obj,
        subject_id=r["subject"],
        scope=r["qualifiers"]["scope"],
        predicate_id=r["predicate"],
        predicate_version=r["predicate_version"],
        minimum=r["min_independent_sources"],
        query=term,
        as_of="2027-03-25T00:00:00Z" if old else r["as_of"],
        versions={"A": version},
        snapshot=seq,
        access=ACL,
    )
    q["id"] = h(q)
    return q


def timeline(items, receipts, *, unknown=None, old=False, live=False):
    policy = {k: v for k, v in P.items() if k not in ("time_vectors", "snapshots")}
    policy.update(access_scope=ACL, ontology=SEED["version"], snapshots={})
    subjects = list(dict.fromkeys(s["requirement"]["subject"] for s in items))
    steps = []
    previous_finish = ""
    for i, (s, src) in enumerate(zip(items, receipts, strict=True)):
        r = s["requirement"]
        if live:
            t = datetime.fromisoformat(src["start"])
            finish = src["finish"]
        else:
            t = datetime.fromisoformat(DAY) + timedelta(
                minutes=10 * i, days=100 if old else 0
            )
            finish = iso(t + timedelta(seconds=5))
        start = iso(t)
        policy["snapshots"][f"K{i+1}"] = start
        if i:
            require(previous_finish <= start, "future delivery")
        previous_finish = finish
        require(
            start <= finish and src["available"] == i + 2 and src["query"] == s["term"],
            "receipt availability",
        )
        ver = src["version"]
        if unknown is not None and s["cohort"] < unknown * len(subjects):
            ver = None
        q = bind(r, src["query"], i + 1, ver, old)
        after = bind(r, src["query"], i + 2, ver, old)
        write = (
            None
            if src["status"] == "MISSING_RESPONSE"
            else packet(q, s, src, i, finish, start, live)
        )
        steps.append(
            dict(
                q=q,
                next=after,
                write=write,
                receipt=h(src),
                episode=s["episode"],
                group=s["group"],
                cohort=s["cohort"],
                research_id=s["research_id"],
                requirement=r["id"],
            )
        )
    policy["snapshots"][f"K{len(steps)+1}"] = finish
    return dict(policy=policy, tables=registry(subjects), steps=steps)


def synthetic():
    items = tasks()
    receipts = [fake(s, i) for i, s in enumerate(items)]
    return items, receipts


def actual(folder):
    from record import validate

    data = frozen(folder)
    items = []
    receipts = []
    for i, step in enumerate(data["steps"]):
        file = folder / f"active-search-{i+20:03}"
        req = validate(read(file.with_suffix(".request")))
        ans = validate(read(file.with_suffix(".response")))
        require(
            req["id"] == ans["request_id"]
            and req["requirement_id"] == step["requirement"]["id"]
            and req["research_id"] == step["research_id"]
            and req["query"] == data["queries"][i + 20]["query"],
            "request drift",
        )
        for row in (req, ans):
            require(
                row["id"] == digest({k: v for k, v in row.items() if k != "id"}),
                "receipt hash",
            )
        items.append(dict(step, term=req["query"]))
        receipts.append(
            dict(
                request=req["id"],
                response=ans["id"],
                status=ans["status"],
                query=req["query"],
                version=ans["version"],
                start=req["requested_at"],
                finish=ans["received_at"],
                available=i + 2,
                document=None,
                complete=ans["complete"],
            )
        )
    return items, receipts
