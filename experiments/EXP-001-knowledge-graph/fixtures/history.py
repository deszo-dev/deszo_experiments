"""Independent temporal regressions. Frozen D0 and R01–R08 inputs stay unchanged."""

from fixtures.generate import (
    Corpus,
    P,
    PUBLIC,
    OLD,
    SW,
    ERP,
    FRESH,
    request,
    registry,
    sha,
    encode,
    check_schema,
)
from fixtures.adversarial import MISS, UNKNOWN, UNKNOWN_BOUND, YES

HIT = ("SATISFIED", "HISTORICAL", "NONE")
JUNE2 = "2022-06-02T00:00:00Z"
JUNE3 = "2022-06-03T00:00:00Z"
JUNE4 = "2022-06-04T00:00:00Z"
WINDOW = [OLD, JUNE4]


def build():
    d = Corpus()
    registry(d)
    queries, gold = [], []

    def case(n, name, decision, *, current=False, derived=False, k=1):
        q = request(
            n,
            ERP if derived else SW,
            snapshot=k,
            historical=None if current else WINDOW,
        )
        q["id"] = sha(encode(q))
        queries.append(q)

        def expected(outcome):
            status, reason, dispatch = outcome
            ok = status == "SATISFIED"
            return dict(
                status=status,
                reason=reason,
                dispatch=dispatch,
                deficit=0,
                observations=[d.by_label[f"c{n}"]] if ok else [],
                edges=["erp"] if derived and ok else [],
            )

        gold.append(
            dict(
                name="H/" + name,
                id=q["id"],
                B1=expected(decision),
                B0=expected(MISS if derived else decision),
            )
        )

    d.fact(1, end=JUNE2, date=JUNE3)
    case(1, "observation-after-end", MISS)
    d.fact(2, end=JUNE2, date=OLD)
    case(2, "partial-state", MISS)
    d.fact(3, start=OLD, end=JUNE4, date=JUNE3)
    case(3, "exact-boundaries", HIT)
    case(3, "derived", HIT, derived=True)
    d.fact(4, start=JUNE2, date=JUNE3)
    case(4, "late-start", MISS)
    d.fact(5, end=UNKNOWN_BOUND, date=JUNE3)
    case(5, "unknown-end", UNKNOWN)
    d.fact(
        6,
        end={"from": JUNE3, "to": "2022-06-05T00:00:00Z", "precision": "range"},
        date=JUNE2,
    )
    case(6, "uncertain-end", UNKNOWN)
    d.fact(7, date=JUNE4)
    case(7, "observation-at-end", MISS)
    d.fact(8, date={"from": JUNE3, "to": JUNE4, "precision": "day"}, end=JUNE4)
    case(8, "day-within", HIT)
    d.fact(9, date=FRESH, start="2026-11-21T00:00:00Z")
    case(9, "current-observed-too-early", MISS, current=True)
    d.fact(10, date=FRESH, start=FRESH)
    case(10, "current-inclusive", YES, current=True)
    d.fact(
        11,
        date={"from": FRESH, "to": "2026-11-21T00:00:00Z", "precision": "day"},
        start="2026-11-20T12:00:00Z",
    )
    case(11, "current-straddles-start", UNKNOWN, current=True)
    for n, end in [(12, JUNE2), (13, JUNE4)]:
        aid = d.fact(n, date=JUNE3)
        d.put(
            "events",
            f"end{n}",
            assertion=aid,
            kind="ended",
            at=2,
            effective=end,
            evidence="Ended",
            access=PUBLIC,
        )
    case(12, "before-event", HIT)
    case(12, "ended-in-window", MISS, k=2)
    case(13, "ended-at-boundary", HIT, k=2)
    data = dict(
        tables=d.rows,
        queries=queries,
        policy={k: v for k, v in P.items() if k != "time_vectors"},
    )
    check_schema("d0", data)
    return data, gold
