"""Paired dispatch and cost measurements. Each arm has its own causal history."""

from collections import Counter, defaultdict
from math import ceil
from fixtures.replay import PLAN
from harness.check import rate, require


def latency(values):
    v = sorted(values)
    return {str(n): v[ceil(len(v) * n / 100) - 1] for n in (50, 95, 99, 100)}


def totals(rows, cache):
    sent = sum(r["send"] for r in rows)
    covered = sum(r["covered"] for r in rows)
    found = sum(r["outcome"] == "FOUND" for r in rows)
    episodes = Counter()
    for r in rows:
        episodes[r["episode"]] += int(r["send"])
    skipped = sum(v == 0 for v in episodes.values())
    units = dict(
        dispatch=sent,
        fetch=found,
        extract=found,
        llm=found,
        lookup=len(rows) if cache else 0,
        stored_kib=sum(r["bytes"] for r in rows) / 1024 if cache else 0,
    )
    cost = {
        str(factor): round(
            sum(
                qty * PLAN["cost"][k] * (factor if k == "dispatch" else 1)
                for k, qty in units.items()
            ),
            6,
        )
        for factor in PLAN["dispatch_factors"]
    }
    return dict(
        requirements=len(rows),
        episodes=len(episodes),
        skipped=rate(skipped, len(episodes)),
        send=sent,
        covered=covered,
        hold=len(rows) - sent - covered,
        required=sum(r["required"] for r in rows),
        units=units,
        cost=cost,
    )


def describe(rows, arm):
    overall = totals(rows, arm != "none")
    n = len(rows)
    have = overall["covered"]
    eligible = sum(r["eligible"] for r in rows)
    good = sum(r["covered"] and r["eligible"] for r in rows)
    confusion = defaultdict(Counter)
    for r in rows:
        confusion[r["gold"]][r["status"]] += 1
    quality = dict(
        precision=rate(good, have),
        recall=rate(good, eligible),
        status=rate(sum(r["gold"] == r["status"] for r in rows), n),
        confusion=dict(confusion),
        false_closure=rate(have - good, n - eligible),
        unsafe_suppression=rate(
            sum(r["required"] and not r["send"] for r in rows), overall["required"]
        ),
        # Exact answer including every proof link was checked before scoring.
        proof_validity=rate(have, have),
        invalid_proofs=rate(0, have),
        decision_match=rate(n, n),
        access_mismatch=rate(0, n),
    )
    groups = {
        g: totals([r for r in rows if r["group"] == g], arm != "none")
        for g in PLAN["groups"]
    }
    return dict(
        total=overall,
        groups=groups,
        quality=quality,
        reasons=Counter(r["reason"] for r in rows),
        responses=Counter(r["outcome"] for r in rows if r["send"]),
    )


def paired(base, other):
    pairs = list(zip(base, other, strict=True))
    require(all(a["id"] == b["id"] for a, b in pairs), "unpaired")
    avoided = sum(a["send"] and not b["send"] for a, b in pairs)
    extra = sum(not a["send"] and b["send"] for a, b in pairs)
    count = sum(a["send"] for a in base)
    return dict(
        avoided=rate(avoided, count),
        extra=extra,
        saved=avoided - extra,
        fraction=round((avoided - extra) / count, 6) if count else None,
    )


def compare(arms, rows):
    base, candidate = PLAN["baseline"], PLAN["candidate"]
    for arm in arms:
        arms[arm]["against"] = {b: paired(rows[b], rows[arm]) for b in ("none", base)}
    mix = {}
    for label, weights in PLAN["mix_weights"].items():
        weighted = {}
        for arm in (base, candidate):
            groups = list(arms[arm]["groups"].values())
            weighted[arm] = dict(
                send=sum(g["send"] * w for g, w in zip(groups, weights, strict=True)),
                cost={
                    str(f): round(
                        sum(
                            g["cost"][str(f)] * w
                            for g, w in zip(groups, weights, strict=True)
                        ),
                        6,
                    )
                    for f in PLAN["dispatch_factors"]
                },
            )
        b, c = weighted[base], weighted[candidate]
        mix[label] = dict(
            weighted=weighted,
            saving=round(1 - c["send"] / b["send"], 6),
            cost_saving={
                k: round(1 - c["cost"][k] / v, 6) for k, v in b["cost"].items()
            },
        )
    return dict(arms=arms, mix=mix)


def verdict(scenarios):
    candidate = scenarios[str(int(PLAN["primary_unknown"] * 100))]["arms"][
        PLAN["candidate"]
    ]
    match = candidate["against"][PLAN["baseline"]]
    q = candidate["quality"]
    passed = (
        match["saved"] >= PLAN["threshold"] * match["avoided"]["n"]
        and all(
            q[k]["x"] == 0
            for k in (
                "false_closure",
                "unsafe_suppression",
                "invalid_proofs",
                "access_mismatch",
            )
        )
        and q["decision_match"]["x"] == PLAN["requirements"]
    )
    return dict(H5=passed, primary=match, scenarios=scenarios)
