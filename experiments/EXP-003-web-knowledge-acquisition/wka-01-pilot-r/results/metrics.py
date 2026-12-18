"""Public summaries from anonymous group counts and family-level fact intersections."""

from collections import Counter
import csv
from io import StringIO
import random

VIEWS = ("automatic", "v2", "strict", "guarded", "sensitivity")
MODES = "ACH"
PAIRS = ("AC", "AH", "CH")
SPLITS = ("plan", "complete", "diagnostic", "remainder")
SERIES = ("F", "I", "FI")
SEED = 20261218
SAMPLES = 999
COSTS = "attempts calls completed input cached output tokens process_ms turn_ms failed_ms wait_ms route_ns".split()
SCORES = "correct semantic reading evidence identity fully_wrong shared direct confirmed".split()
FACTS = "tp fp fn duplicates direct".split()
DELTA = "won lost new_false".split()


def ordered(data, fields):
    return {k: data[k] for k in fields}


def ratio(x, y):
    return x / y if y else None


def difference(x, y):
    return y - x if x is not None and y is not None else None


def table(rows):
    buffer = StringIO(newline="")
    fields = list(dict.fromkeys(name for row in rows for name in row))
    writer = csv.DictWriter(buffer, fields, lineterminator="\n")
    writer.writeheader()
    writer.writerows(
        {
            key: round(val, 9) if isinstance(val, float) else val
            for key, val in row.items()
        }
        for row in rows
    )
    return buffer.getvalue().encode()


def add(dicts):
    total = Counter()
    for d in dicts:
        total.update(d)
    return dict(total)


def select(data, split, series):
    key = "plan" if split == "complete" else split
    groups = [
        g
        for g in data["groups"]
        if g["series"] in series
        and (key == "plan" or (g["rank"] <= 7) == (key == "diagnostic"))
    ]
    return groups, {
        i: data["facts"][key][str(i)] for i in sorted({g["family"] for g in groups})
    }


def rates(c):
    tp, fp, fn = c["tp"], c["fp"], c["fn"]
    return dict(
        precision=ratio(tp, tp + fp),
        recall=ratio(tp, tp + fn),
        f1=ratio(2 * tp, 2 * tp + fp + fn),
    )


def side(groups, facts, v, mode):
    summaries = [g["views"][v]["sides"][mode] for g in groups]
    counts = add(
        {
            k: r[k]
            for k in (
                "n",
                "direct",
                "confirmed",
                "correct",
                "semantic",
                "reading",
                "evidence",
                "identity",
                "fully_wrong",
            )
        }
        for r in summaries
    )
    cost = ordered(add(g["costs"][mode] for g in groups), COSTS)
    out = dict(
        groups=len(groups),
        families=len(facts),
        **counts,
        correct_rate=ratio(counts["correct"], counts["n"]),
        all_correct=sum(r["correct"] == r["n"] for r in summaries),
        max_errors=max(r["n"] - r["correct"] for r in summaries),
        max_shared=max(r["shared"] for r in summaries),
        shared_groups=sum(r["shared"] > 1 for r in summaries),
        undelivered=0,
        missing_calls=cost["calls"] - cost["completed"],
        **cost,
        extra_payment=None
    )
    for criterion in ("proved", "semantic"):
        fc = ordered(add(r[v][criterion]["sides"][mode] for r in facts.values()), FACTS)
        out.update({criterion + "_" + k: w for k, w in dict(**fc, **rates(fc)).items()})
    tp = out["proved_tp"]
    for k in ("tokens", "process_ms", "turn_ms", "route_ns"):
        out[k + "_per_tp"] = ratio(cost[k], tp)
    return out


def vector(groups, facts, mode):
    facts_side = facts["strict"]["proved"]["sides"][mode]
    return (
        sum(g["n"] for g in groups),
        sum(g["views"]["strict"]["sides"][mode]["correct"] for g in groups),
        facts_side["tp"],
        facts_side["fp"],
        facts_side["fn"],
        sum(g["costs"][mode]["tokens"] for g in groups),
        sum(g["costs"][mode]["process_ms"] for g in groups),
        sum(g["costs"][mode]["turn_ms"] for g in groups),
    )


def stats(vec):
    n, correct, tp, fp, fn, tokens, process, turn = vec
    return dict(
        correct=correct,
        correct_rate=ratio(correct, n),
        tp=tp,
        fp=fp,
        fn=fn,
        **rates(dict(tp=tp, fp=fp, fn=fn)),
        tokens=tokens,
        tokens_per_tp=ratio(tokens, tp),
        process_ms=process,
        turn_ms=turn
    )


def changes(left, right):
    d = {key: difference(left[key], right[key]) for key in left}
    d["token_saving"] = ratio(left["tokens"] - right["tokens"], left["tokens"])
    return d


def indices(n):
    rng = random.Random(SEED)
    for _ in range(SAMPLES):
        yield [rng.randrange(n) for _ in range(n)]


def bounds(draws):
    values = sorted(x for x in draws if x is not None)
    if len(values) != SAMPLES:
        return dict(valid=len(values), lo=None, hi=None)
    return dict(valid=len(values), lo=values[24], hi=values[973])


def interval(groups, facts):
    by_mode = {
        k: [
            vector([g for g in groups if g["family"] == i], f, k)
            for i, f in facts.items()
        ]
        for k in MODES
    }

    def contrasts(index):
        values = {
            k: stats(tuple(map(sum, zip(*(rows[j] for j in index), strict=True))))
            for k, rows in by_mode.items()
        }
        return {
            (x + y, name): value
            for x, y in PAIRS
            for name, value in changes(values[x], values[y]).items()
        }

    points = contrasts(range(len(facts)))
    sample = {key: [] for key in points}
    for index in indices(len(facts)):
        for key, value in contrasts(index).items():
            sample[key].append(value)
    return [
        dict(pair=p, metric=key, point=v, **bounds(sample[p, key]))
        for (p, key), v in points.items()
    ]


def route(groups, view):
    items = [
        (
            g["repeated"],
            g["views"][view]["sides"]["C"],
            g["views"][view]["transitions"]["CH"],
        )
        for g in groups
    ]
    yes = [(r, t) for marked, r, t in items if marked]
    no = [r for marked, r, _ in items if not marked]
    tp = sum(r["correct"] < r["n"] for r, _ in yes)
    fn = sum(r["correct"] < r["n"] for r in no)
    wrong = sum(r["n"] - r["correct"] for r, _ in yes)
    correct = sum(r["correct"] for r, _ in yes)
    fixed = sum(t["won"] for _, t in yes)
    spoiled = sum(t["lost"] for _, t in yes)
    return dict(
        marked=len(yes),
        unmarked=len(no),
        tp=tp,
        fp=len(yes) - tp,
        fn=fn,
        tn=len(no) - fn,
        precision=ratio(tp, len(yes)),
        recall=ratio(tp, tp + fn),
        repeated=wrong + correct,
        wrong=wrong,
        correct=correct,
        fixed=fixed,
        spoiled=spoiled,
        fix_rate=ratio(fixed, wrong),
        spoil_rate=ratio(spoiled, correct),
        route_ns=sum(g["costs"]["H"]["route_ns"] for g in groups),
        extra_tokens=sum(
            g["costs"]["H"]["tokens"] - g["costs"]["C"]["tokens"] for g in groups
        ),
    )


def pairs(groups, facts, v, values):
    for x, y in PAIRS:
        p = x + y
        need = ordered(add(g["views"][v]["transitions"][p] for g in groups), DELTA)
        fact = add(r[v]["proved"]["changes"][p] for r in facts.values())
        semantic = add(r[v]["semantic"]["changes"][p] for r in facts.values())
        a, b = values[x], values[y]
        yield dict(
            pair=p,
            **need,
            won_tp=fact["won"],
            lost_tp=fact["lost"],
            common_tp=fact["common"],
            semantic_won_tp=semantic["won"],
            semantic_lost_tp=semantic["lost"],
            delta_correct_rate=difference(a["correct_rate"], b["correct_rate"]),
            delta_tp=difference(a["proved_tp"], b["proved_tp"]),
            delta_tokens=b["tokens"] - a["tokens"],
            token_saving=ratio(a["tokens"] - b["tokens"], a["tokens"])
        )


def render(payload):
    summary, comparisons, confusion, intervals, selection, per_group = (
        [],
        [],
        [],
        [],
        [],
        [],
    )
    cached = {}
    for split in SPLITS:
        for series in SERIES:
            groups, facts = select(payload, split, series)
            tag = dict(split=split, series=series)
            if split != "complete":
                cached[series] = interval(groups, facts)
            intervals.extend(dict(**tag, view="strict", **r) for r in cached[series])
            for v in VIEWS:
                tag["view"] = v
                values = {k: side(groups, facts, v, k) for k in MODES}
                comparisons.extend(
                    dict(**tag, **r) for r in pairs(groups, facts, v, values)
                )
                selection.append(dict(**tag, **route(groups, v)))
                for k in MODES:
                    summary.append(dict(**tag, mode=k, **values[k]))
                    for criterion in ("confusion", "errors"):
                        counts = add(
                            g["views"][v]["sides"][k][criterion] for g in groups
                        )
                        confusion.extend(
                            dict(
                                **tag,
                                mode=k,
                                criterion=criterion,
                                code=code,
                                count=counts[code]
                            )
                            for code in sorted(counts)
                        )
    for g in payload["groups"]:
        row = {
            k: g[k]
            for k in (
                "pair",
                "rank",
                "family",
                "series",
                "order",
                "n",
                "repeated",
                "extra_calls",
            )
        }
        row["reasons"] = "|".join(g["reasons"])
        for k in MODES:
            row.update(
                {
                    k + "_" + field: n
                    for field, n in ordered(
                        g["views"]["strict"]["sides"][k], SCORES
                    ).items()
                }
            )
            row.update(
                {
                    k + "_" + field: n
                    for field, n in ordered(g["costs"][k], COSTS).items()
                }
            )
        for p in PAIRS:
            row.update(
                {
                    p + "_" + field: n
                    for field, n in ordered(
                        g["views"]["strict"]["transitions"][p], DELTA
                    ).items()
                }
            )
        per_group.append(row)
    return {
        suffix: table(rows)
        for suffix, rows in (
            (".csv", summary),
            ("-pairs.csv", comparisons),
            ("-groups.csv", per_group),
            ("-classes.csv", confusion),
            ("-routing.csv", selection),
            ("-intervals.csv", intervals),
        )
    }
