"""KG-01 counterexamples. Separate inputs and answer bindings, no changes to D0."""

from fixtures.generate import (
    Corpus,
    registry,
    request,
    P,
    ERP,
    OTHER,
    OWN,
    AS_OF,
    OLD,
    sha,
    encode,
    check_schema,
    second,
    PRIVATE,
)

MISS = ("MISSING", "NO_MATCH", "SEND_A")
UNKNOWN = ("UNRESOLVED", "UNKNOWN_TIME", "SEND_A")
LIMIT = ("UNRESOLVED", "TRUNCATED", "DEFER_LOCAL")
CLASS = ("SATISFIED", "CLASS", "NONE")
YES = ("SATISFIED", "EXACT", "NONE")
NO = ("EXPLICIT_NEGATIVE", "DIRECT_NEGATIVE", "NONE")
PART = ("PARTIAL", "COUNT_GAP", "SEND_A")
CLASH = ("CONFLICT", "CLASS_CONFLICT", "SEND_A")
UNKNOWN_BOUND = {"precision": "unknown", "from": None, "to": None}


def build():
    d = Corpus()
    registry(d)
    queries = []
    gold = []

    def case(name, q, decision, support=(), path=(), deficit=0, *, exact=None):
        q["id"] = sha(encode(q))
        queries.append(q)

        def expected(result, obs=(), edges=(), missing=0):
            status, reason, dispatch = result
            return dict(
                status=status,
                reason=reason,
                dispatch=dispatch,
                deficit=missing,
                observations=sorted(d.by_label[k] for k in obs),
                edges=list(edges),
            )

        semantic = expected(decision, support, path, deficit)
        gold.append(
            dict(
                name=name,
                id=q["id"],
                B1=semantic,
                B0=expected(*exact) if exact else semantic,
            )
        )

    def edge(label, src, dst, *, start=None, end=None, version=1, **kwargs):
        d.edge(label, src, dst, **kwargs)
        r = d.index["relations", label]
        r["version"] = version
        r["valid_time"] = {"from": second(start), "to": second(end)}

    def product(label):
        value = "software:" + label
        d.put("entities", value, kind="product", title=label)
        return value

    # Different temporal contexts on isolated paths. The endpoint alone cannot establish validity.
    overlap = {
        "from": "2026-11-30T00:00:00Z",
        "to": "2026-12-02T00:00:00Z",
        "precision": "range",
    }
    for n, (label, lo, hi, status) in enumerate(
        [
            ("expired", None, "2026-11-01T00:00:00Z", MISS),
            ("future", "2026-12-02T00:00:00Z", None, MISS),
            ("unknown", UNKNOWN_BOUND, None, UNKNOWN),
            ("straddles", None, overlap, UNKNOWN),
            ("exclusive", None, AS_OF, MISS),
            ("inclusive", AS_OF, None, CLASS),
        ],
        1,
    ):
        item = product(label)
        d.fact(n, item)
        edge(label, item, ERP, start=lo, end=hi, version=7)
        case(
            "R01/" + label,
            request(n, ERP),
            status,
            [f"c{n}"] if status == CLASS else [],
            [label] if status == CLASS else [],
            exact=(MISS,),
        )
    item = product("historical")
    d.fact(7, item, date=OLD)
    edge("past", item, ERP, end="2023-01-01T00:00:00Z", version=4)
    case(
        "R01/history",
        request(7, ERP, historical=[OLD, "2022-06-02T00:00:00Z"]),
        ("SATISFIED", "HISTORICAL", "NONE"),
        ["c7"],
        ["past"],
        exact=(MISS,),
    )
    item = product("alternate")
    d.fact(8, item)
    edge("ambiguous", item, ERP, start=UNKNOWN_BOUND)
    edge("approved-now", item, ERP, version=5)
    case(
        "R01/alternative",
        request(8, ERP),
        CLASS,
        ["c8"],
        ["approved-now"],
        exact=(MISS,),
    )
    for n, label, hi, expected in [
        (9, "obsolete", "2026-11-01T00:00:00Z", YES),
        (10, "possible", UNKNOWN_BOUND, UNKNOWN),
    ]:
        item = product(label)
        d.fact(n, item)
        d.fact(n, ERP, neg=True, label="deny" + label)
        edge(label, item, ERP, end=hi)
        case(
            "R01/guard-" + label,
            request(n, item),
            expected,
            [f"c{n}"] if expected == YES else [],
        )
    # Reuse the R4 predicate from the registry, scoped to the historical period.
    d.index["relations", "r4"]["valid_time"]["to"] = second("2023-01-01T00:00:00Z")
    d.fact(11, pred=OWN)
    d.fact(11, neg=True, label="negative11")
    case("R01/r4-expired", request(11), NO, ["negative11"])
    d.fact(12, pred=OWN, date=OLD)
    d.index["relations", "r4"]["version"] = 11
    case(
        "R01/r4-past",
        request(12, historical=[OLD, "2022-06-02T00:00:00Z"]),
        ("SATISFIED", "HISTORICAL", "NONE"),
        ["c12"],
        ["r4"],
        exact=(MISS,),
    )

    # Identity, not the number of class claims or independent checks, determines cardinality.
    for n in [20, 21, 22]:
        d.fact(n, ERP)
        if n != 22:
            d.fact(n, label=f"product{n}")
            d.fact(n, label=f"repeat{n}")
        if n == 21:
            d.fact(n, OTHER, label="other21")
        q = request(n, ERP, coverage="count", threshold=2)
        broad = (PART, [f"c{n}"], [], 2)
        if n == 20:
            case(
                "R02/exact-plus-exists", q, PART, ["product20"], ["erp"], 1, exact=broad
            )
        if n == 21:
            case(
                "R02/two-exact",
                q,
                YES,
                ["product21", "other21"],
                ["erp", "other"],
                exact=broad,
            )
        if n == 22:
            case("R02/only-exists", q, *broad)
            case("R02/presence", request(n, ERP), YES, ["c22"])

    # A single long branch. Never rely on reaching the requested ancestor to detect truncation.
    for i in range(18, 26):
        d.put(
            "concepts", f"class:level{i}", aliases=[str(i)], state="approved", version=1
        )
        edge(
            f"up{i-1}",
            f"class:level{i-1}",
            f"class:level{i}",
            kind="subclass_of",
            version=i,
        )
    item = "software:deeper"
    path = ["deeper"] + [f"up{i}" for i in range(1, 16)]
    for i in (16, 17, 18, 25):
        target = f"class:level{i}"
        n = i + 20
        d.fact(n, item)
        case(
            f"R03/path-{i}",
            request(n, target),
            CLASS if i == 16 else LIMIT,
            [f"c{n}"] if i == 16 else [],
            path if i == 16 else [],
            exact=(MISS,),
        )
        n = i + 40
        d.fact(n, item)
        d.fact(n, target, neg=True, label=f"none{n}")
        case(
            f"R03/guard-{i}",
            request(n, item),
            CLASH if i == 16 else LIMIT,
            [f"c{n}", f"none{n}"] if i == 16 else [],
            path if i == 16 else [],
        )
    d.fact(70)
    case("R03/unrelated-root", request(70, ERP), CLASS, ["c70"], ["erp"], exact=(MISS,))
    edge(
        "hidden-step", "class:level25", "class:root", kind="subclass_of", access=PRIVATE
    )

    for n, channel in [(71, "web"), (72, "catalog")]:
        q = request(n, parts=["A1"], channel=channel)
        d.attempt(q, part="A1")
        d.rows["attempts"][-1]["source"] = "B"
        case("R04/" + channel, q, ("MISSING", "SOURCE_MISMATCH", "SEND_A1"))
    q = request(73, parts=["A1", "A2"])
    d.attempt(q, part="A1")
    d.attempt(q, part="A2")
    d.rows["attempts"][-1]["source"] = "B"
    case("R04/mixed", q, ("MISSING", "REUSE_A1_ONLY", "SEND_A2"))
    q = request(74, parts=["A1"])
    d.attempt(q, part="A1", result="FAILED", complete=False, age=10)
    d.rows["attempts"][-1]["source"] = "B"
    case("R04/backoff", q, ("MISSING", "SOURCE_MISMATCH", "SEND_A1"))
    case(
        "R08/multi-send",
        request(75, parts=["A1", "A2"]),
        ("MISSING", "NO_MATCH", "SEND_A1+A2"),
    )
    # Four disjoint pairs allow committed erasure of either source for either matcher.
    for n in range(80, 84):
        labels = [f"pair{n}-{k}" for k in ("A", "B")]
        for label in labels:
            d.fact(n, label=label)
        case(f"R05/pair-{n}", request(n, minimum=2), YES, labels)
    data = {
        "tables": d.rows,
        "queries": queries,
        "policy": {k: v for k, v in P.items() if k != "time_vectors"},
    }
    check_schema("d0", data)
    return data, gold
