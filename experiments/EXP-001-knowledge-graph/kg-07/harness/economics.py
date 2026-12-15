"""Paired comparisons by company, episode counts and explicit hypothetical rates."""

from collections import Counter, defaultdict
from math import ceil, sqrt
import random

from common import require

PAIRS = [
    ("A1", "A4"),
    ("A2", "A3"),
    ("A3", "A4"),
    ("A2", "A4"),
    ("A3-no-attempts", "A3"),
    ("A0", "A4"),
]
SCENARIOS = {
    "included_calls": dict(
        search=0, fetch=0, minute=0, seed_minutes=0, per_review=0, edge=0
    ),
    "low_price": dict(
        search=1, fetch=0.1, minute=15, seed_minutes=60, per_review=0, edge=5
    ),
    "illustrative": dict(
        search=5, fetch=1, minute=20, seed_minutes=60, per_review=1, edge=5
    ),
    "slow_review": dict(
        search=5, fetch=1, minute=20, seed_minutes=60, per_review=1, edge=90
    ),
    "high_price": dict(
        search=20, fetch=4, minute=20, seed_minutes=60, per_review=1, edge=5
    ),
}


def ratio(a, b):
    return round(a / b, 6) if b else None


def rate(a, b):
    if not b:
        return dict(n=a, denominator=b, rate=None, wilson95=None)
    z = 1.959963984540054
    p = a / b
    center = (p + z * z / (2 * b)) / (1 + z * z / b)
    half = z * sqrt(p * (1 - p) / b + z * z / (4 * b * b)) / (1 + z * z / b)
    return dict(
        n=a,
        denominator=b,
        rate=ratio(a, b),
        wilson95=[round(max(0, center - half), 6), round(min(1, center + half), 6)],
    )


def quantiles(values):
    data = sorted(values)
    return {
        f"p{k}": data[ceil(len(data) * k / 100) - 1] if data else None
        for k in [50, 95, 99]
    }


def cluster95(pairs):
    data = list(pairs)
    if not data or not sum(a for a, _ in data):
        return None
    if all(a == b for a, b in data):
        return [0, 0]
    rand = random.Random(1729)
    samples = []
    for _ in range(5000):
        left, right = map(sum, zip(*rand.choices(data, k=len(data))))
        if left:
            samples.append((left - right) / left)
    samples.sort()
    return [round(samples[int(q * (len(samples) - 1))], 6) for q in [0.025, 0.975]]


def pair(x, y, clusters):
    by_company = defaultdict(lambda: [0, 0])
    by_task = defaultdict(lambda: [0, 0])
    avoided = extra = 0
    for a, b in zip(x, y, strict=True):
        require(a["requirement"] == b["requirement"], "unpaired")
        for key, bucket in [("cohort", by_company), ("group", by_task)]:
            bucket[a[key]][0] += a["sent"]
            bucket[a[key]][1] += b["sent"]
        avoided += a["sent"] and not b["sent"]
        extra += b["sent"] and not a["sent"]
    left, right = map(sum, zip(*by_company.values()))

    def delta(a, b):
        return dict(baseline=a, candidate=b, net=a - b, saving=ratio(a - b, a))

    out = delta(left, right)
    out.update(avoided=avoided, extra=extra)
    require(left - right == avoided - extra, "arithmetic")
    if clusters:
        out.update(
            company_count=len(by_company),
            bootstrap95=cluster95(by_company.values()),
            by_group={k: delta(*v) for k, v in by_task.items()},
        )
        # Standardize by episode, then reweight three plausible mixes.
        scenarios = {}
        for label, weights in [
            ("no_setup", {"setup": 0}),
            ("repeat_heavy", {"repeat": 4}),
            ("cold_heavy", {"setup": 5}),
            ("stricter_heavy", {"stricter": 4}),
        ]:
            left_count, right_count = map(
                sum,
                zip(
                    *[
                        (weights.get(k, 1) * a, weights.get(k, 1) * b)
                        for k, (a, b) in by_task.items()
                    ]
                ),
            )
            scenarios[label] = delta(left_count, right_count)
        out["mix_sensitivity"] = scenarios
    return out


def rollup(rows):
    episodes = defaultdict(list)
    for r in rows:
        episodes[r["episode"]].append(r)
    sufficient = sum(r["sufficient"] for r in rows)
    return dict(
        requirements=len(rows),
        episodes=len(episodes),
        sufficient_episodes=sum(
            all(x["sufficient"] for x in v) for v in episodes.values()
        ),
        sent=sum(x["sent"] for x in rows),
        fetch=sum(x["fetch"] for x in rows),
        extracted=sum(x["extract"] for x in rows),
        review=sum(x["review"] for x in rows),
        errors=sum(x["error"] for x in rows),
        new_edges=sum(x["edges"] for x in rows),
        prior_dispatch=dict(Counter(x["pre"] for x in rows)),
        initial_state=dict(Counter(x["state"] for x in rows)),
        ending_state=dict(Counter(x["outcome"] for x in rows)),
        remaining=dict(Counter(x["post"] for x in rows)),
        sufficient=sufficient,
        unknown=len(rows) - sufficient,
        reused=sum(x["pre"] == "NONE" for x in rows),
        holds=sum(x["pre"].startswith("HOLD") for x in rows),
        deferred=sum(x["pre"].startswith("DEFER") for x in rows),
        witnesses=sum(x["witnesses"] for x in rows),
        db_write_rows=sum(x["added"] + 2 for x in rows),
        db_read_assessments=3 * len(rows),
    )


def model(arms):
    results = {}
    for name, p in SCENARIOS.items():
        result = {}
        for arm, x in arms.items():
            gross = x["sent"] * p["search"] + x["fetch"] * p["fetch"]
            labour = (x["review"] * p["per_review"] + x["new_edges"] * p["edge"]) * p[
                "minute"
            ]
            subtotal = round(gross + labour, 5)
            fixed = p["seed_minutes"] * p["minute"]
            result[arm] = dict(
                external=round(gross, 5),
                labour=labour,
                marginal=subtotal,
                with_seed=subtotal + fixed,
                amortized_10=subtotal + fixed / 10,
                per_sufficient=ratio(subtotal, x["sufficient"]),
                per_research=ratio(subtotal, x["episodes"]),
                per_complete_research=ratio(subtotal, x["sufficient_episodes"]),
            )
        savings = {}
        for baseline in ("A1", "A2"):
            savings[baseline] = {
                k: round(result[baseline][k] - result["A4"][k], 4)
                for k in ("external", "marginal", "with_seed", "amortized_10")
            }
        results[name] = dict(rates=p, arms=result, saving_A4_vs=savings)
    return dict(
        currency="RUB",
        mode="hypothetical partial costs only",
        unknown=[
            "internal_provider",
            "normalization",
            "cpu",
            "storage",
            "maintenance",
            "actual_reviewer_minutes",
            "actual_seed_cost",
        ],
        scenarios=results,
    )


def compare(arms, detail):
    base = arms["A0"]
    branches = {k: rollup(v) for k, v in arms.items()}
    for k, rows in arms.items():
        info = branches[k]
        info["gained_vs_A0"] = sum(
            a["sufficient"] and not b["sufficient"]
            for a, b in zip(rows, base, strict=True)
        )
        info["lost_vs_A0"] = sum(
            not a["sufficient"] and b["sufficient"]
            for a, b in zip(rows, base, strict=True)
        )
        info["reuse_rate"] = ratio(info["reused"], info["requirements"])
        if detail:
            info["groups"] = {
                g: rollup([r for r in rows if r["group"] == g])
                for g in sorted({r["group"] for r in rows})
            }
    paired = {a + "-" + b: pair(arms[a], arms[b], detail) for a, b in PAIRS}
    out = dict(branches=branches, paired=paired)
    if detail:
        out["tariff_sensitivity"] = model(branches)
    return out
