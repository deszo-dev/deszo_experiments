"""D3: frozen, offline source timeline. No decisions or gold labels go into the worker."""

from datetime import timedelta
import json
from random import Random

from fixtures.generate import (
    AS_OF,
    FRESH,
    NOW,
    OTHER,
    P,
    ROOT,
    SW,
    Corpus,
    encode,
    registry,
    request,
    sha,
)

PLAN = json.loads((ROOT / "fixtures/kg06_plan.json").read_bytes())
SECONDARY = "software:proposed"
CLASS = "class:enterprise_software"
ALIAS = "применяет 1С:ERP"
APPROVED = {ALIAS: SW}
EMPTY = "NOT_FOUND_WITHIN_SCOPE"


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def response(q, seq, t, n, result):
    c = Corpus()
    done = iso(t + timedelta(seconds=5))
    c.attempt(
        q,
        version=q["versions"]["A"],
        result=result,
        complete=result in ("FOUND", EMPTY),
    )
    c.rows["attempts"][0].update(
        id=f"attempt:d3:{seq:04d}",
        at=seq + 2,
        started=iso(t),
        finished=done,
        recorded_at=done,
    )
    if result == "FOUND":
        target = q["target"]["id"]
        c.fact(
            n,
            SW if target == CLASS else target,
            label=f"d3-{seq:04d}",
            date=FRESH if q["as_of"] == AS_OF else q["as_of"],
            fetched=done,
        )
        for table in ("assertions", "observations"):
            c.rows[table][0].update(at=seq + 2, recorded_at=done)
    return {k: v for k, v in c.rows.items() if v}


def scenario(fraction):
    size = PLAN["cohorts"]
    rng = Random(PLAN["seed"])
    steps, snapshots = [], {}
    episode = 0
    for group in PLAN["groups"]:
        order = list(range(1, size + 1))
        rng.shuffle(order)
        for cohort in order:
            start = NOW + timedelta(
                minutes=70 * episode,
                days=100 if group == "disjoint_or_freshness" else 0,
            )
            episode += 1
            offset = len(steps)
            profile = (cohort - 1) % 6
            changed = profile == 2
            version = "v2" if changed else "v1"

            def task(n, obj=SW, result="FOUND", v="v1", **changes):
                seq = len(steps)
                t = start + timedelta(minutes=seq - offset)
                snapshots[f"K{seq+1}"] = iso(t)
                visible = None if cohort <= size * fraction else v
                q = request(
                    n, obj, snapshot=seq + 1, versions={"A": visible}, **changes
                )
                q["id"] = sha(encode(q))
                steps.append(
                    dict(
                        episode=episode,
                        group=group,
                        cohort=cohort,
                        q=q,
                        write=response(q, seq, t, n, result),
                    )
                )

            if group == "setup":
                task(cohort)
                task(
                    cohort + size,
                    SECONDARY,
                    {0: "FAILED", 1: "PARTIAL"}.get(profile, EMPTY),
                )
            elif group == "repeat":
                task(cohort)
                task(cohort + size, SECONDARY, "FOUND" if changed else EMPTY, version)
            elif group == "extend":
                task(cohort)
                task(cohort, OTHER)
            elif group == "stricter":
                task(cohort, minimum=2)
            elif group == "overlap":
                task(cohort, APPROVED[ALIAS], query=ALIAS)
                task(cohort, CLASS)
            elif group == "disjoint_or_freshness":
                if (cohort - 1) % 12 < 6:
                    task(cohort, as_of=iso(start))
                    task(
                        cohort + size, SECONDARY, "FOUND" if changed else EMPTY, version
                    )
                else:
                    task(cohort + 2 * size, as_of=iso(start))
                    task(cohort + 3 * size, SECONDARY, EMPTY, as_of=iso(start))
            else:
                raise ValueError(group)
    snapshots[f"K{len(steps)+1}"] = iso(start + timedelta(minutes=2))
    if len(steps) != PLAN["requirements"] or episode != PLAN["episodes"]:
        raise ValueError("D3 coverage")
    return dict(unknown=round(fraction * 100), steps=steps), snapshots


def build():
    c = Corpus()
    registry(c)
    c.rows["relations"] = [edge for edge in c.rows["relations"] if edge["at"] == 1]
    p = {k: v for k, v in P.items() if k not in ("time_vectors", "snapshots")}
    scenarios = []
    for fraction in PLAN["unknown_fractions"]:
        sc, clock = scenario(fraction)
        if p.setdefault("snapshots", clock) != clock:
            raise ValueError("timeline changed")
        scenarios.append(sc)
    return dict(
        policy=p,
        tables=c.rows,
        arms=PLAN["arms"],
        replays=PLAN["replays"],
        scenarios=scenarios,
    )
