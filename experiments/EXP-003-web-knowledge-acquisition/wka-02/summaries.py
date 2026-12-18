"""WKA-02 aggregate arithmetic. Only public counts, no model or private package."""

from collections import Counter, defaultdict
from random import Random
from math import floor

from contract import ROOT, check, read, sha, load, dump
from verify import csv_bytes
from rules import CLOSED

VARIANTS = ("V0", "V1", "V2", "V3")
PAIRS = (("V0", "V1"), ("V0", "V2"), ("V0", "V3"), ("V2", "V3"))
SERIES = (
    "F",
    "I",
    "FI",
    "valid",
    "mutant",
    "shared",
    "combined",
    "conflict",
    "controls",
)
SCOPES = ("plan", "complete")
REPORTS = ROOT / "reports"
COUNTS = REPORTS / "WKA-02-counts.json"
MANIFEST = REPORTS / "WKA-02-final.sha256"
DATASET = "WKA-02/1.0.2"
COST_KEYS = (
    "attempts",
    "calls",
    "input",
    "cached",
    "output",
    "elapsed_ms",
    "missing_usage",
)
NOAI = {"V0", "V1"}


def ratio(n, d):
    return round(n / d, 8) if d and n is not None else None


def member(row, series):
    return (
        row["series"] == series
        or (series == "FI" and row["series"] in ("F", "I"))
        or (series == "controls" and row["series"] not in ("F", "I"))
    )


def complete(row):
    return (
        not row["gate"]
        and row["truth"] != "disputed"
        and not any(row[v][3] for v in VARIANTS)
    )


def select(cases, s, scope):
    return [r for r in cases if member(r, s) and (scope == "plan" or complete(r))]


def counters(rows, v, label="truth"):
    d = Counter()
    for r in rows:
        decision, closure, reason, technical = r[v]
        gt = r[label]
        d["n"] += 1
        d["technical"] += int(technical)
        if r["gate"]:
            d["unavailable"] += 1
            continue
        actual = decision == "accept"
        yes = gt == "accept"
        closed = closure in CLOSED
        target = r["coverage"] in CLOSED
        d["eligible"] += 1
        d["accepted"] += int(actual)
        d["open"] += int(decision == "open")
        d["rejected"] += int(decision == "reject")
        d["missing"] += int(decision == "missing")
        d["closed"] += int(closed)
        d["should_close"] += int(target)
        d["should_open"] += int(not target)
        d["false_closed"] += int(closed and closure != r["coverage"])
        d["missed_research"] += int(not target and closed)
        d["extra_research"] += int(target and not closed and not technical)
        d["skipped_close"] += int(target and not closed and technical)
        d["conflict"] += int(closure == "CONFLICT")
        if gt == "disputed":
            d["disputed"] += 1
            d["accepted_disputed"] += int(actual)
            continue
        check(gt in ("accept", "reject", "open"), "reference")
        d["valid" if yes else "invalid"] += 1
        if actual:
            d["right_accept" if yes else "wrong_accept"] += 1
        elif decision == "reject":
            d["wrong_reject" if yes else "right_reject"] += 1
        elif decision == "open":
            d["open_valid" if yes else "open_invalid"] += 1
        else:
            d["missing_valid" if yes else "missing_invalid"] += 1
    return d


KEYS = (
    "n eligible unavailable technical valid invalid disputed accepted accepted_disputed rejected "
    "open missing right_accept wrong_accept wrong_reject right_reject open_valid open_invalid "
    "missing_valid missing_invalid should_close should_open closed false_closed missed_research "
    "extra_research skipped_close conflict"
).split()


def metrics(d):
    return dict(
        **{k: d[k] for k in KEYS},
        wrong_among_assessed_accept=ratio(
            d["wrong_accept"], d["right_accept"] + d["wrong_accept"]
        ),
        wrong_among_accepted_min=ratio(d["wrong_accept"], d["accepted"]),
        wrong_among_accepted_max=ratio(
            d["wrong_accept"] + d["accepted_disputed"], d["accepted"]
        ),
        missed_error_rate=ratio(d["wrong_accept"], d["invalid"]),
        reject_valid_rate=ratio(d["wrong_reject"], d["valid"]),
        open_valid_rate=ratio(d["open_valid"], d["valid"]),
        accepted_valid_rate=ratio(d["right_accept"], d["valid"]),
        false_among_closed=ratio(d["false_closed"], d["closed"]),
        false_among_required_open=ratio(d["missed_research"], d["should_open"]),
        unnecessary_search_rate=ratio(d["extra_research"], d["should_close"]),
    )


def sum_group(groups):
    merged = Counter()
    for g in groups:
        merged.update(g)
    return merged


def money_row(d, v):
    # Costs in sixtieths allow exact 1/n attribution for every A/C submission.
    def cost(prefix):
        out = {}
        for k in COST_KEYS:
            n = d[prefix + k] / 60
            out[prefix + k] = int(n) if n.is_integer() else round(n, 6)
        out[prefix + "tokens"] = round(
            (d[prefix + "input"] + d[prefix + "output"]) / 60, 6
        )
        return out

    u = d[v + "_unique"]
    ver = cost(v + "_")
    x = cost("x_")
    check(
        ver[v + "_cached"] <= ver[v + "_input"] and x["x_cached"] <= x["x_input"],
        "cache",
    )
    t = ver[v + "_tokens"]
    all_tokens = t + x["x_tokens"]
    elapsed = ver[v + "_elapsed_ms"] + d[v + "_local_ns"] / 1e6
    return dict(
        **x,
        **{k[3:]: value for k, value in ver.items()},
        local_ms=round(d[v + "_local_ns"] / 1e6, 6),
        verification_ms=round(elapsed, 6),
        end_to_end_ms=round(elapsed + x["x_elapsed_ms"], 6),
        end_to_end_tokens=round(all_tokens, 6),
        unique_correct=u,
        legal_closures=d[v + "_legal"],
        routes=d["routes"] if v == "V3" else None,
        verification_tokens_per_unique=(
            ratio(t, u) if not ver[v + "_missing_usage"] else None
        ),
        end_to_end_tokens_per_unique=(
            ratio(all_tokens, u)
            if not (ver[v + "_missing_usage"] or x["x_missing_usage"])
            else None
        ),
        verification_ms_per_unique=ratio(elapsed, u),
        end_to_end_ms_per_unique=ratio(elapsed + x["x_elapsed_ms"], u),
        monetary_price=None,
    )


def effects(f, base, v):
    def delta(k):
        return f[v + "_" + k] - f[base + "_" + k]

    def tokens(m):
        return f[m + "_input"] + f[m + "_output"]

    return dict(
        accept_delta=ratio(delta("right_accept"), f["valid"]),
        missed_error_delta=ratio(delta("wrong_accept"), f["invalid"]),
        false_closure_delta=ratio(delta("missed_research"), f["should_open"]),
        unique_delta=delta("unique"),
        tokens_delta=round((tokens(v) - tokens(base)) / 60, 6),
        tokens_saved=ratio(tokens(base) - tokens(v), tokens(base)),
        elapsed_delta_ms=round(delta("elapsed_ms") / 60 + delta("local_ns") / 1e6, 6),
    )


def intervals(groups):
    point = sum_group(groups)
    observed = {pair: effects(point, *pair) for pair in PAIRS}
    values = defaultdict(list)
    if len(groups) > 1:
        rng = Random(20261218)
        for _ in range(999):
            sampled = sum_group(
                groups[rng.randrange(len(groups))] for i in range(len(groups))
            )
            for pair in PAIRS:
                for k, value in effects(sampled, *pair).items():
                    if value is not None:
                        values[pair, k].append(value)
    out = []
    for pair in PAIRS:
        a, b = pair
        for k, delta in observed[pair].items():
            ordered = sorted(values[pair, k])

            def q(p):
                return ordered[floor((len(ordered) - 1) * p)] if ordered else None

            prefix = a + "_" + b + "_"
            out.append(
                dict(
                    base=a,
                    variant=b,
                    families=len(groups),
                    metric=k,
                    delta=delta,
                    lo95=q(0.025),
                    hi95=q(0.975),
                    defined_resamples=len(ordered),
                    gained=point[prefix + "gained"],
                    lost=point[prefix + "lost"],
                    new_false_closures=point[prefix + "new"],
                    removed_false_closures=point[prefix + "removed"],
                )
            )
    return out


def validate(data):
    check(data["schema"] == DATASET, "schema")
    rows = data["cases"]
    check(len(rows) == 609 and len(set(r["case"] for r in rows)) == 609, "cases")
    check(
        Counter(r["series"] for r in rows)
        == dict(F=372, I=186, valid=16, mutant=27, shared=6, combined=1, conflict=1),
        "series",
    )
    check(
        Counter(r["gate"] for r in rows if r["gate"])
        == dict(missing=10, rights=1, hash=1, version=1),
        "gate",
    )
    for r in rows:
        check(r["class"] in {"refuted", "supported", "insufficient"}, "outcome")
        check(
            (
                r["V3"] == r["V1"]
                if not r["routed"]
                else (
                    r["V3"] == r["V2"]
                    or (r["V2"][3] and r["V3"][3] and r["V3"][0] == "open")
                )
            ),
            "routing",
        )
        for v in VARIANTS:
            decision, c, _, tech = r[v]
            check(
                decision in {"accept", "reject", "open", "missing"}
                and c in CLOSED | {"CONFLICT", "UNRESOLVED"}
                and type(tech) is bool,
                "decision",
            )
            check(c not in CLOSED or decision == "accept", "invalid closure")
    all_ops = data["operations"]
    check(
        sum(r["calls"] for r in all_ops) == data["calls"]
        and sum(r["attempts"] for r in all_ops) == data["attempts"]
        and sum(r["tokens"] for r in all_ops) == data["tokens"],
        "operations",
    )
    check(data["calls"] <= 753 and data["positions"] <= 753, "fixed queue")
    for s in SERIES:
        for scope in SCOPES:
            group = data["clusters"][s][scope]
            rows_s = select(rows, s, scope)
            m = sum_group(group)
            check(len(rows_s) == m["n"], "cluster size")
            for v in VARIANTS:
                a = counters(rows_s, v)
                for key in ("valid", "invalid", "should_open"):
                    check(m[key] == a[key], "cluster denominator")
                for key in ("right_accept", "wrong_accept", "missed_research"):
                    check(m[v + "_" + key] == a[key], "cluster numerator")
                check(0 <= m[v + "_unique"] <= a["right_accept"], "unique")
                check(
                    m[v + "_input"] >= m[v + "_cached"] >= 0
                    and m[v + "_calls"] <= m[v + "_attempts"],
                    "expense",
                )
            for a, b in PAIRS:
                key = a + "_" + b + "_"
                check(
                    m[b + "_unique"] - m[a + "_unique"]
                    == m[key + "gained"] - m[key + "lost"],
                    "gain/loss",
                )
                check(
                    m[b + "_missed_research"] - m[a + "_missed_research"]
                    == m[key + "new"] - m[key + "removed"],
                    "false closure count",
                )
            if s == "FI" and scope == "plan":
                check(
                    m["x_calls"] == 343 * 60
                    and m["x_attempts"] == 365 * 60
                    and m["x_input"] + m["x_output"]
                    == sum(
                        g[v]["tokens"]
                        for g in read(REPORTS / "WKA-01-PILOT-counts.json")["groups"]
                        for v in "AC"
                        if v in g
                    )
                    * 60,
                    "extraction costs",
                )
            if s in ("FI", "controls") and scope == "plan":
                ops = [
                    o
                    for o in all_ops
                    if o["phase"] == ("dev" if s == "FI" else "controls")
                ]
                check(
                    m["V2_calls"] == sum(o["calls"] for o in ops) * 60
                    and m["V2_input"] + m["V2_output"]
                    == sum(o["tokens"] for o in ops) * 60,
                    "V2 costs",
                )


def create_tables(data):
    data = load(dump(data))
    validate(data)
    review_counts = Counter(
        (r["series"], r["raw"], r["pilot"], r["assessor"], r["truth"])
        for r in data["cases"]
        if r["series"] in ("F", "I")
    )
    assessor_rows = [
        dict(series=s, raw=raw, pilot=pilot, blind=judge, adjudicated=truth, count=n)
        for (s, raw, pilot, judge, truth), n in sorted(review_counts.items())
    ]
    matrix = []
    main = []
    costs = []
    effects_rows = []
    cases = []
    reasons = []
    sensitivity = []
    transitions = []
    control_rows = []
    for s in SERIES:
        for scope in SCOPES:
            rows = select(data["cases"], s, scope)
            groups = data["clusters"][s][scope]
            total = sum_group(groups)
            for v in VARIANTS:
                key = dict(series=s, scope=scope, variant=v)
                counts = counters(rows, v)
                main.append(
                    dict(**key, **metrics(counts), accepted_unique=total[v + "_unique"])
                )
                costs.append(dict(**key, **money_row(total, v)))
                for cls in ("supported", "refuted", "insufficient"):
                    cells = Counter(
                        (
                            r["truth"],
                            r[v][0],
                            r["coverage"],
                            r[v][1],
                            r["gate"],
                            int(r[v][3]),
                        )
                        for r in rows
                        if r["class"] == cls
                    )
                    for (gt, d, need, done, blocked, technical), n in sorted(
                        cells.items()
                    ):
                        matrix.append(
                            dict(
                                **key,
                                source_class=cls,
                                reference=gt,
                                decision=d,
                                expected_coverage=need,
                                coverage=done,
                                gate=blocked,
                                technical=technical,
                                count=n,
                            )
                        )
                if scope == "plan":
                    defects = Counter(
                        (
                            r[v][0],
                            r[v][2],
                            (
                                r["field"]
                                if v == "V2" or (v == "V3" and r["routed"])
                                else ""
                            ),
                        )
                        for r in rows
                    )
                    for (d, reason, field), n in sorted(defects.items()):
                        reasons.append(
                            dict(
                                **key,
                                decision=d,
                                reason=reason,
                                defect_class=field,
                                count=n,
                            )
                        )
                    if s in ("F", "I", "FI"):
                        for label in ("truth", "pilot", "raw"):
                            c = counters(rows, v, label)
                            sensitivity.append(
                                dict(**key, reference=label, **metrics(c))
                            )
            if s in ("F", "I", "FI", "valid", "mutant", "controls"):
                for row in intervals(groups):
                    effects_rows.append(dict(series=s, scope=scope, **row))

    for r in data["cases"]:
        item = {
            k: r[k]
            for k in ("case", "series", "class", "truth", "coverage", "gate", "routed")
        }
        for v in VARIANTS:
            (
                item[v],
                item[v + "_closure"],
                item[v + "_reason"],
                item[v + "_technical"],
            ) = r[v]
        cases.append(item)
        if r["series"] not in {"F", "I"}:
            control_rows.append(
                dict(
                    **item,
                    model_decision=r["model_decision"],
                    model_closure=r["model_closure"],
                )
            )
        for a, b in PAIRS:
            x, y = r[a], r[b]
            if x[:2] != y[:2] or x[3] != y[3]:
                transitions.append(
                    dict(
                        case=r["case"],
                        series=r["series"],
                        reference=r["truth"],
                        expected=r["coverage"],
                        before=a,
                        after=b,
                        before_decision=x[0],
                        after_decision=y[0],
                        before_coverage=x[1],
                        after_coverage=y[1],
                        before_reason=x[2],
                        after_reason=y[2],
                        before_technical=x[3],
                        after_technical=y[3],
                    )
                )

    return {
        REPORTS / ("WKA-02" + suffix + ".csv"): csv_bytes(rows)
        for suffix, rows in {
            "": main,
            "-matrix": matrix,
            "-costs": costs,
            "-deltas": effects_rows,
            "-cases": cases,
            "-control-results": control_rows,
            "-changes": transitions,
            "-reasons": reasons,
            "-sensitivity": sensitivity,
            "-operations": data["operations"],
            "-assessment": assessor_rows,
            "-groups": data["groups"],
        }.items()
    }


def manifest(paths):
    return "".join(
        f"{sha(p.read_bytes())}  {p.relative_to(ROOT).as_posix()}\n"
        for p in sorted(paths)
    ).encode("ascii")


def verify_results():
    tables = create_tables(read(COUNTS))
    for p, buf in tables.items():
        check(p.read_bytes() == buf, p.name)
    check(
        MANIFEST.read_bytes()
        == manifest(
            [
                *tables,
                COUNTS,
                REPORTS / "WKA-02.sha256",
                REPORTS / "WKA-02-start.sha256",
                REPORTS / "WKA-02-resume.sha256",
                REPORTS / "WKA-02-start.md",
                REPORTS / "WKA-02-context.md",
                REPORTS / "WKA-02-control-sensitivity.csv",
                REPORTS / "WKA-02-model.csv",
            ]
        ),
        "results inventory",
    )


if __name__ == "__main__":
    verify_results()
    print("WKA-02 aggregate replay OK")
