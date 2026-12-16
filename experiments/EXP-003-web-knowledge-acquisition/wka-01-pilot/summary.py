"""Public recalculation from anonymous counts. No access to any model, request or label."""

from collections import Counter, defaultdict
import csv
from io import StringIO
from random import Random
from statistics import mean

from common import SEED, CLASSES, check, REPORTS, read

STEM = "WKA-01-PILOT"
RECEIPT = REPORTS / (STEM + "-counts.json")
CSV = REPORTS / (STEM + ".csv")
PAIRS = REPORTS / (STEM + "-pairs.csv")
COSTS = (
    "calls",
    "attempts",
    "input",
    "cached",
    "output",
    "tokens",
    "turn_ms",
    "process_ms",
)
VIEWS = ("semantic", "proved")


def ratio(num, den):
    if not den or num is None:
        return None
    return round(num / den, 8)


def scores(tp, fp, fn):
    return dict(
        tp=tp,
        fp=fp,
        fn=fn,
        precision=ratio(tp, tp + fp),
        recall=ratio(tp, tp + fn),
        f1=ratio(2 * tp, 2 * tp + fp + fn),
    )


def classify(confusion):
    classes = []
    metrics = {}
    for expected in CLASSES:
        v = Counter(confusion.get(expected, {}))
        check(set(v) <= set(CLASSES) | {"technical"}, "invalid prediction")
        if sum(v.values()) == 0:
            continue
        classes.append(expected)
        tp = v[expected]
        fp = sum(x.get(expected, 0) for k, x in confusion.items() if k != expected)
        metrics[expected] = dict(
            scores(tp, fp, sum(v.values()) - tp),
            count=sum(v.values()),
            technical=v["technical"],
            false_support=v["supported"] if expected != "supported" else None,
            false_support_rate=ratio(v["supported"], sum(v.values()))
            if expected != "supported"
            else None,
        )
    macro = mean(metrics[k]["f1"] for k in classes) if classes else None
    return dict(
        classes=classes, by_class=metrics, macro=round(macro, 8) if classes else None
    )


def fact_totals(families, mode, view):
    sums = Counter()
    for fam in families:
        sums.update(fam[mode][view])
    return dict(
        scores(*(sums[k] for k in ("tp", "fp", "fn"))),
        unique=sums["tp"] + sums["fn"],
        candidates=sums["tp"] + sums["fp"],
        duplicates=sums["duplicates"],
        direct=sums["direct"],
    )


def deltas(families):
    values = {}
    for view in VIEWS:
        a = fact_totals(families, "A", view)
        c = fact_totals(families, "C", view)
        check(a["unique"] == c["unique"], "asymmetric reference")
        values[view] = ratio(c["tp"] - a["tp"], a["unique"])
    values["requirements"] = ratio(
        sum(fam["won"] - fam["lost"] for fam in families), sum(f["n"] for f in families)
    )
    values["errors"] = sum(fam["lost"] - fam["won"] for fam in families)
    return values


def intervals(families):
    if not families:
        return {}
    result = deltas(families)
    draws = defaultdict(list)
    rng = Random(SEED)
    for _ in range(999):
        sample = [rng.choice(families) for _ in families]
        for k, d in deltas(sample).items():
            if d is not None:
                draws[k].append(d)

    def bounds(v):
        a = sorted(v)
        return [a[int((len(a) - 1) * p)] for p in (0.025, 0.975)] if a else [None, None]

    return {
        k: dict(delta=v, interval=bounds(draws[k]), draws=len(draws[k]))
        for k, v in result.items()
    }


def rows_csv(rows):
    buf = StringIO()
    w = csv.DictWriter(buf, fieldnames=list(rows[0]), lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue().encode("utf8")


def pairs_csv(groups):
    rows = []
    for g in groups:
        if g["series"] == "S":
            continue
        row = {
            k: g[k]
            for k in (
                "series",
                "pair",
                "family",
                "order",
                "n",
                "complete",
                "won",
                "lost",
            )
        }
        for mode in "AC":
            row.update({mode + "_" + k: g[mode][k] for k in sorted(g[mode])})
        row["coverage_delta"] = ratio(g["won"] - g["lost"], g["n"])
        row["error_delta"] = g["lost"] - g["won"]
        row["semantic_recall_delta"] = ratio(
            g["C"]["meaningful"] - g["A"]["meaningful"], g["A"]["direct"]
        )
        row["proof_recall_delta"] = ratio(
            g["C"]["supported_proved"] - g["A"]["supported_proved"], g["A"]["direct"]
        )
        rows.append(row)
    return rows_csv(rows)


def side(groups, cohort, mode):
    n = sum(g["n"] for g in groups)
    totals = Counter()
    for g in groups:
        totals.update(g[mode])
    cls = cohort[mode]
    matrix = cls["confusion"]
    check(
        sum(sum(c.values()) for c in matrix.values()) == n
        and sum(c.get("technical", 0) for c in matrix.values()) == n - totals["valid"],
        "confusion totals",
    )
    check(
        n
        >= totals["sent"]
        >= totals["completed"]
        >= totals["valid"]
        >= totals["correct"],
        "coverage",
    )
    families = cohort["families"]
    facts = {v: fact_totals(families, mode, v) for v in VIEWS}
    check(
        facts["proved"]["tp"] <= facts["semantic"]["tp"]
        and facts["proved"]["direct"] == totals["direct"],
        "proof counts",
    )
    check(
        totals["tokens"] == totals["input"] + totals["output"]
        and totals["cached"] <= totals["input"],
        "token double count",
    )
    result = dict(
        n=n,
        groups=len(groups),
        families=len(families),
        mode=mode,
        totals=totals,
        classes=classify(matrix),
        facts=facts,
        coverage=ratio(totals["correct"], n),
        assessment=cls,
    )
    costs = {}
    for key in COSTS:
        total = (
            None
            if key in ["input", "cached", "output", "tokens"]
            and totals["missing_usage"]
            else totals[key]
        )
        costs[key] = dict(
            total=total,
            per_requirement=ratio(total, n),
            per_proof=ratio(total, facts["proved"]["tp"]),
        )
    result["costs"] = costs
    return result


def compare_sides(data, groups, cohort):
    a, c = data["A"], data["C"]
    won = sum(g["won"] for g in groups)
    lost = sum(g["lost"] for g in groups)
    check(
        c["totals"]["correct"] - a["totals"]["correct"] == won - lost, "paired coverage"
    )
    facts = cohort["families"]
    check(
        sum(f["won"] for f in facts) == won and sum(f["lost"] for f in facts) == lost,
        "families",
    )
    result = dict(won=won, lost=lost, delta=intervals(facts), savings={})
    for key in COSTS:
        savings = {}
        for unit, base in a["costs"][key].items():
            grouped = c["costs"][key][unit]
            savings[unit] = (
                ratio(base - grouped, base) if base and grouped is not None else None
            )
        result["savings"][key] = savings
    for view in VIEWS:
        result[view] = {
            k: sum(f[view][k] for f in facts) for k in ("won", "lost", "common")
        }
        p = result[view]
        check(
            a["facts"][view]["tp"] == p["lost"] + p["common"]
            and c["facts"][view]["tp"] == p["won"] + p["common"],
            "fact transition",
        )
    result["new_false_support"] = sum(f["new_false_support"] for f in facts)
    result["quality_gate"] = bool(groups) and not (
        result["proved"]["lost"] or result["new_false_support"] or won < lost
    )
    return result


def cohorts(groups):
    paired = [g for g in groups if g["series"] != "S"]
    for series in ("F", "I", "FI", "S", "I_all"):
        rows = (
            [g for g in groups if g["series"] in ("S", "I")]
            if series == "I_all"
            else paired
            if series == "FI"
            else [g for g in groups if g["series"] == series]
        )
        both = series not in ("S", "I_all")
        yield series, "plan", rows, "AC" if both else "A"
        if both:
            yield series, "complete", [g for g in rows if g["complete"]], "AC"


def recalculate(receipt):
    groups = receipt["groups"]
    check(Counter(g["series"] for g in groups) == Counter(F=31, I=25, S=36), "scope")
    check(len({g["pair"] for g in groups}) == 92, "repeated group")
    for g in groups:
        modes = "A" if g["series"] == "S" else "AC"
        check(
            g["complete"] == all(g[m]["valid"] == g["n"] for m in modes),
            "incomplete pair",
        )
        check(g["won"] + g["lost"] <= g["n"], "double count")
        check(
            all(g[m]["planned_calls"] == (g["n"] if m == "A" else 1) for m in modes),
            "call count",
        )
    result = {}
    for s, scope, rows, modes in cohorts(groups):
        tag = s + "_" + scope
        cohort = receipt["cohorts"][tag]
        check(
            len({g["family"] for g in rows}) == len(cohort["families"]), "family count"
        )
        check(
            sum(g["n"] for g in rows) == sum(f["n"] for f in cohort["families"]),
            "family weights",
        )
        data = {m: side(rows, cohort, m) for m in modes}
        if "C" in modes:
            data["comparison"] = compare_sides(data, rows, cohort)
        result[tag] = data
    for tag, n, unique, families in [
        ("F", 186, 126, 5),
        ("I", 75, 56, 12),
        ("FI", 261, 182, 17),
        ("S", 36, 29, 10),
        ("I_all", 111, 85, 16),
    ]:
        for m, item in result[tag + "_plan"].items():
            if m in ("A", "C"):
                check(
                    item["n"] == n == item["totals"]["available"]
                    and item["facts"]["proved"]["unique"] == unique
                    and item["families"] == families,
                    "reference coverage",
                )
    return result


def metrics_csv(data):
    rows = []
    for name, d in data.items():
        series, scope = name.rsplit("_", 1)
        for mode in ("A", "C"):
            if mode not in d:
                continue
            s = d[mode]

            def emit(metric, value):
                rows.append(
                    dict(
                        series=series,
                        scope=scope,
                        mode=mode,
                        metric=metric,
                        value=value,
                    )
                )

            for k in ("groups", "families", "n", "coverage"):
                emit(k, s[k])
            for k in sorted(s["totals"]):
                emit(k, s["totals"][k])
            emit("money", None)
            emit("subscription_share", None)
            for key, v in s["costs"].items():
                for unit, total in v.items():
                    emit("cost." + key + "." + unit, total)
            for true in CLASSES:
                for predicted in (*CLASSES, "technical"):
                    emit(
                        f"matrix.{true}.{predicted}",
                        s["assessment"]["confusion"].get(true, {}).get(predicted, 0),
                    )
            emit("macro_classes", "|".join(s["classes"]["classes"]))
            emit("macro_f1", s["classes"]["macro"])
            for k, counts in s["classes"]["by_class"].items():
                for metric, value in counts.items():
                    emit(k + "." + metric, value)
            for view in VIEWS:
                for k, v in s["facts"][view].items():
                    emit("facts." + view + "." + k, v)
            for key in ("errors", "initial_errors", "attempts", "matches"):
                for k, v in sorted(s["assessment"][key].items()):
                    emit(key + "." + k, v)
        if "comparison" in d:
            mode = "C-A"
            comparison = d["comparison"]
            for k in ("won", "lost", "new_false_support", "quality_gate"):
                emit(k, comparison[k])
            for v in VIEWS:
                for metric, value in comparison[v].items():
                    emit(v + "." + metric, value)
            for k, v in comparison["delta"].items():
                for label, value in zip(
                    ("delta", "lo95", "hi95", "draws"),
                    (v["delta"], *v["interval"], v["draws"]),
                    strict=True,
                ):
                    emit(k + "." + label, value)
            for key, v in comparison["savings"].items():
                for unit, value in v.items():
                    emit("saving." + key + "." + unit, value)
    return rows_csv(rows)


if __name__ == "__main__":
    r = read(RECEIPT)
    d = recalculate(r)
    check(
        metrics_csv(d) == CSV.read_bytes()
        and pairs_csv(r["groups"]) == PAIRS.read_bytes(),
        "aggregate drift",
    )
    print("Summary and paired matrix reproduced from anonymous counts.")
