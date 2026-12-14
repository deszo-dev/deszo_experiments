"""KG02-R01..R03. No changes to D0, its 34 counterexamples or the history set."""

from copy import deepcopy
from fixtures.generate import (
    Corpus,
    registry,
    request,
    encode,
    sha,
    P,
    PUBLIC,
    PRIVATE,
    OTHER,
    SW,
    ERP,
    AS_OF,
    check_schema,
)


def build():
    d = Corpus()
    registry(d)
    aid = d.fact(1, label="first")
    d.fact(1, label="second")
    d.fact(2, OTHER, label="other")
    hidden = Corpus()
    hidden.fact(3, access=PRIVATE, label="secret")
    hidden.fact(4, evidence_access=PRIVATE, label="hidden-document")
    qs = [request(1, minimum=2), request(2, OTHER), request(3, access=PRIVATE)]
    for q in qs:
        q["id"] = sha(encode(q))
    seed = dict(
        tables=d.rows,
        queries=qs,
        policy={k: v for k, v in P.items() if k != "time_vectors"},
    )
    check_schema("d0", seed)
    check_schema("d0", seed | {"tables": hidden.rows})
    probes = []
    missing = "0" * 64

    def case(name, table, row):
        probes.append(dict(name="R01/" + name, table=table, row=row))

    # All content-derived IDs are recomputed after changing the foreign reference.
    for name, field in [
        ("missing-assertion", "assertion"),
        ("missing-evidence", "evidence"),
    ]:
        row = deepcopy(d.rows["observations"][0])
        row[field] = missing
        row["id"] = sha(
            encode(["D0", row["check_id"], row["assertion"], row["evidence"]])
        )
        case(name, "observations", row)
    row = d.rows["evidence"][0] | {"version": missing}
    row["id"] = sha(encode([row["version"], row["locator"], row["sha256"]]))
    case("missing-version", "evidence", row)
    row = d.rows["versions"][0] | {"source": "src:missing"}
    row["id"] = sha(encode([row["source"], row["sha256"]]))
    case("missing-source", "versions", row)
    for name, patch in [
        ("missing-subject", dict(subject_id="company:missing")),
        ("missing-predicate", dict(predicate_version=33)),
        ("missing-object", dict(object=dict(kind="entity_ref", id="software:missing"))),
        ("wrong-object-kind", dict(object=dict(kind="entity_ref", id=ERP))),
        (
            "wrong-concept-kind",
            dict(object=dict(kind="concept_ref", id=SW), quantifier="exists"),
        ),
    ]:
        body = d.rows["assertions"][0]["body"] | patch
        key = sha(P["assertion_namespace"].encode() + b"\0" + encode(body))
        case(name, "assertions", d.rows["assertions"][0] | dict(body=body, id=key))
    for name, patch in [
        ("missing-relation-start", dict(src="software:missing")),
        ("missing-relation-end", dict(dst="class:missing")),
        ("wrong-relation-kind", dict(src=ERP, dst=SW)),
        ("self-relation", dict(dst=SW)),
    ]:
        case(name, "relations", d.rows["relations"][0] | dict(id=name, **patch))
    for name, patch in [
        ("event-assertion", dict(assertion=missing)),
        ("event-replacement", dict(replacement=missing)),
    ]:
        e = Corpus()
        e.put(
            "events",
            name,
            **(
                dict(
                    assertion=aid,
                    kind="ended",
                    at=2,
                    effective=AS_OF,
                    evidence="end",
                    access=PUBLIC,
                )
                | patch
            ),
        )
        case(name, "events", e.rows["events"][0] | patch)
    case(
        "missing-parent",
        "entities",
        d.rows["entities"][0] | dict(id="company:child", parent="company:missing"),
    )
    case(
        "archive-company",
        "archive",
        dict(id="company:missing", snapshot="archive@1", growth=11),
    )
    temp = Corpus()
    temp.attempt(qs[0])
    case(
        "attempt-subject",
        "attempts",
        temp.rows["attempts"][0] | dict(subject="company:missing"),
    )
    cert = dict(
        id=missing,
        version="v1",
        catalog="A",
        at=1,
        recorded_at=AS_OF,
        as_of=AS_OF,
        expected=["A1"],
        checked=["A1"],
        scope=qs[0]["scope"],
        errors=0,
        access=PUBLIC,
        predicate="uses_software@1",
        items=[],
        subject="company:C1",
    )
    for name, patch in [
        ("certificate-subject", dict(subject="company:missing")),
        ("certificate-predicate", dict(predicate="unknown@1")),
        ("certificate-item", dict(items=["software:missing"])),
    ]:
        case(name, "certificates", cert | patch)
    return dict(seed=seed, hidden=hidden.rows, probes=probes)
