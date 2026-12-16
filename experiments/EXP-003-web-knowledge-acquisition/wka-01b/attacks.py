"""No-document diagnostics. Only the diagnostics scorer sees the answers."""

from collections import Counter
import json
import math
import re
from decimal import Decimal
from prepare import dump, check

VIEWS = ("meta", "question", "group", "redacted")


def frequency(labels):
    return Counter(labels).most_common(1)[0][0]


def projection(packet, target, view):
    task = next(t for t in packet["tasks"] if t["id"] == target)
    questions = packet["tasks"]
    if view == "meta":
        return dict(
            version=packet["version"],
            subject=packet["subject"],
            as_of=packet["as_of"],
            ids=[t["id"] for t in questions],
            target=target,
        )
    if view == "question":
        return task["requirement"]
    if view == "group":
        return [task["requirement"], [t["requirement"] for t in questions]]
    if view == "redacted":
        return {
            **packet,
            "target": target,
            "blocks": [dict(id=b["id"], kind=b["kind"]) for b in packet["blocks"]],
        }
    raise ValueError("unknown view")


def vector(data):
    """Binary bag of stems, position, group length, ID byte and parity."""
    words = {
        w[:6]
        for w in re.findall(r"[а-яёa-z]+|\d+", dump(data).decode().casefold())
        if len(w) < 15
    }
    if isinstance(data, dict):
        ids = data.get("ids") or [x["id"] for x in data["tasks"]]
        target = data["target"]
        words.update(
            (
                f"size={len(ids)}",
                f"pos={ids.index(target)}",
                "first=" + target[:2],
                f"even={int(target[:2], 16) % 2}",
            )
        )
    return words


def nearest(train, x):
    def score(row):
        other = row[0]
        return len(other & x) / math.sqrt(max(1, len(x) * len(other)))

    return max(train, key=score)[1]


def number(s):
    if s is None:
        return None
    raw = re.sub(r"[\s\u00a0]", "", str(s)).replace(",", ".")
    if re.fullmatch(r"-?\d+(?:\.\d+)?", raw):
        return format(Decimal(raw).normalize(), "f")
    return None


def hidden(j):
    if j["series"] == "K":
        return number(j.get("actual")) if j["outcome"] == "refuted" else None
    a = j["assertion"]
    return number(a["value"]) if a else None


def old_rule(data, outcome):
    if outcome:
        if not isinstance(data, dict):
            return None
        return "supported" if int(data["target"][:2], 16) % 2 else "refuted"
    m = re.search(r"равен (\d+(?:[.,]\d+)?) ", dump(data).decode())
    if m:
        return number(Decimal(m[1].replace(",", ".")) - 1)
    return None


def intervals(rows, truth, methods):
    import numpy as np

    rng = np.random.default_rng(20261216)
    n = len(rows)
    labels = {v: i for i, v in enumerate(sorted(set(truth)))}
    y = np.array([labels[t] for t in truth])
    by_family = sorted({r["family"] for r in rows})
    bases = np.array([by_family.index(r["family"]) for r in rows])
    strata = np.array([r["kind"] for r in rows])
    perms = np.tile(y, (999, 1))
    for t in sorted(set(strata)):
        ix = np.where(strata == t)[0]
        perms[:, ix] = rng.permuted(perms[:, ix], axis=1)
    m = len(by_family)
    samples = rng.integers(0, m, (999, m))
    sizes = np.bincount(bases)[samples].sum(axis=1)
    for name, preds in methods.items():
        p = np.array([labels.get(v, -1) for v in preds])
        good = p == y
        hits = int(good.sum())
        p_perm = (1 + int(((perms == p).sum(axis=1) >= hits).sum())) / 1000
        rates = np.bincount(bases, weights=good)[samples].sum(axis=1) / sizes
        lo, hi = np.quantile(rates, [0.025, 0.975])
        yield name, hits, n, m, round(float(lo), 4), round(float(hi), 4), p_perm


def diagnostics(rows, emit):
    for series in "FIKL":
        for what in ["class", "number"]:
            label = "outcome" if what == "class" else "hidden"
            subset = [r for r in rows if r["series"] == series and r[label] is not None]
            for r in subset:
                train = [
                    t
                    for t in subset
                    if t["split"] == "dev" and t["family"] != r["family"]
                ]
                check(bool(train), "no independent dev training group")
                r["pred"] = {"mode": frequency([t[label] for t in train])}
                for view in VIEWS:
                    tr = [(t["features"][view], t[label]) for t in train]
                    r["pred"][view + "/nearest"] = nearest(tr, r["features"][view])
                    r["pred"][view + "/rule"] = old_rule(
                        r["views"][view], what == "class"
                    )
            for split in ["dev", "closed"]:
                pool = [r for r in subset if r["split"] == split]
                kinds = ["all"] + sorted({r["kind"] for r in pool})
                for kind in kinds:
                    part = [r for r in pool if kind == "all" or r["kind"] == kind]
                    if not part:
                        emit(series, split, kind, what, "mode", 0, 0, 0)
                        continue
                    truth = [r[label] for r in part]
                    methods = {
                        key: [r["pred"][key] for r in part] for key in part[0]["pred"]
                    }
                    for name, *result in intervals(part, truth, methods):
                        emit(series, split, kind, what, name, *result)
                    if series == "K" and kind == "all" and what == "class":
                        for actual in sorted(set(truth)):
                            ix = [i for i, t in enumerate(truth) if t == actual]
                            for name, pred in methods.items():
                                emit(
                                    series,
                                    split,
                                    kind,
                                    "class_recall_" + actual,
                                    name,
                                    sum(pred[i] == actual for i in ix),
                                    len(ix),
                                    len({part[i]["family"] for i in ix}),
                                )
                        # Post-hoc semantic diagnosis only. Never select a new rule on this sample.
                        for method in sorted({r["proposal"] for r in part}):
                            ix = [
                                i for i, r in enumerate(part) if r["proposal"] == method
                            ]
                            emit(
                                series,
                                split,
                                kind,
                                "diagnosis",
                                method,
                                sum(
                                    methods["redacted/nearest"][i] == truth[i]
                                    for i in ix
                                ),
                                len(ix),
                                len({part[i]["family"] for i in ix}),
                            )


def rows_for(schedule, blobs, jobs):
    out = []
    for group in schedule:
        packet = json.loads(blobs[group["calls"]["C"][0]])
        for task in group["tasks"]:
            d, j = jobs[task]
            views = {v: projection(packet, task, v) for v in VIEWS}
            check(all("text" not in x for x in views["redacted"]["blocks"]), "body")
            out.append(
                dict(
                    series=j["series"],
                    kind=j["kind"],
                    split=d["split"],
                    family=d["family"],
                    outcome=j["outcome"],
                    hidden=hidden(j),
                    views=views,
                    proposal=j["method"],
                    features={v: vector(data) for v, data in views.items()},
                )
            )
    return out
