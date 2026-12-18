"""Blind-label diagnostics, support on actual packet indices and post-review applicability."""

from collections import Counter

from guard import LABELS, check
from inputs import FORMS
from assess import SIDES, SCOPES
from replay import rewrite
from pairs import fact, classify, sufficient
from selector import baseline, select
from diagnostics import prepare_metrics, statistics
from review_rules import valid_scan


def isolated_labels(docs, labels, arm, side):
    """Never provide a previous assertion, evidence or other reader to the predictor."""
    out = []
    for d in docs:
        jobs = []
        for j in d["jobs"]:
            if arm != "original" and j["series"] != "I":
                continue
            row = labels[arm, j["id"]][side]
            observed = None if row["outcome"] == "insufficient" else row["value"]
            jobs.append(
                dict(
                    id=j["id"],
                    series=j["series"],
                    outcome=row["outcome"],
                    actual=observed,
                    assertion=dict(value=observed) if observed else None,
                )
            )
        if jobs:
            out.append(dict(family=d["family"], split="dev", jobs=jobs))
    return out


def diagnose(data, labels, packets):
    records = []
    frequencies = []
    for arm in FORMS:
        for side in SIDES:
            cases = isolated_labels(data["docs"], labels, arm, side)
            hist, freq = prepare_metrics(cases, packets[arm])
            records.extend(dict(arm=arm, side=side, **r) for r in hist)
            frequencies.extend(dict(arm=arm, side=side, **r) for r in freq)
    return records, frequencies


def tests(records):
    rows = []
    for arm in FORMS:
        for side in SIDES:
            # Holm family is unchanged: one side, one surface form, series and target.
            hist = [r for r in records if r["arm"] == arm and r["side"] == side]
            rows.extend(dict(arm=arm, side=side, **r) for r in statistics(hist))
    return rows


def visible_references(row, ix, whole):
    """Technical presence is weaker than semantic validation; score these separately."""
    refs = row["refs"]
    if len(refs) != len(set(refs)) or not set(refs) <= ix:
        return False
    if row["identity_block"] != -1 and row["identity_block"] not in ix:
        return False
    if row["outcome"] == "insufficient":
        probe = dict(
            missing=row["missing"],
            reason=row["reason"],
            refs=refs,
            block_count=len(whole),
            search=dict(
                method=row["method"], scope=row["coverage"], checked=row["checked"]
            ),
        )
        return bool(row["method"] and valid_scan(probe) and set(row["checked"]) <= ix)
    return 0 in refs and row["focus"] in refs and row["focus"] > 0


def eligible(data, series, pair, keep):
    """Fixed order. Remove duplicates before rejecting a now singleton grouped task."""
    seen = set()
    for g in data["schedule"]:
        if data["jobs"][g["tasks"][0]][1]["series"] != series:
            continue
        ids = []
        local = set()
        for t in g["tasks"]:
            if t not in keep:
                continue
            k = fact(data["jobs"][t][1])
            if k not in seen and k not in local:
                ids.append(t)
                local.add(k)
        if len(ids) >= (1 if pair in ("A", "AB") else 2):
            seen.update(local)
            yield g, ids


def selections(data, packets):
    """Build a second baseline projection at the same block budget for each group."""
    choices = {}
    for arm in FORMS:
        for gid, group in packets[arm].items():
            whole = group.get("C", group["A"])[0]
            blocks = whole["blocks"]
            tasks = whole["tasks"]
            full = set(range(len(blocks)))
            row = {"full": full}
            if "C" in group:
                by_id = {b["id"]: i for i, b in enumerate(blocks)}
                current = [by_id[b["id"]] for b in group["D"][0]["blocks"]]
                base = baseline(blocks, tasks)
                check(
                    current == select(blocks, tasks, whole["subject"])
                    and len(current) == len(base),
                    "unequal selection",
                )
                check(
                    all(p["blocks"] == group["D"][0]["blocks"] for p in group["B"]),
                    "B/D blocks",
                )
                if arm == "original":
                    check(
                        base == data["choices"][gid]["baseline"]
                        and current == data["choices"][gid]["current"],
                        "archive",
                    )
                row.update(current=set(current), baseline=set(base))
            check(all(p["blocks"] == blocks for p in group["A"]), "A/C blocks")
            choices[arm, gid] = row
    return choices


def matrices(data, labels, review, packets):
    choices = selections(data, packets)
    rows = []
    classes = []
    for arm, s in SCOPES:
        for scope in ("planned", "retained"):
            keep = {
                t
                for (form, t), decision in review.items()
                if form == arm and (scope == "planned" or decision["retained"])
            }
            for pair in (("A",) if s == "K" else ("AC", "BD", "AB", "CD")):
                groups = list(eligible(data, s, pair, keep))
                for method in (
                    ["full"] if pair in ("A", "AC") else ["baseline", "current"]
                ):
                    c = Counter()
                    members = []
                    for g, ids in groups:
                        variants = choices[arm, g["group"]]
                        full = variants["full"]
                        selected = variants[method]
                        blocks = data["blocks"][g["version"]]
                        size = sum(
                            1 + len(blocks[i]["text"].encode()) for i in selected
                        )
                        c.update(
                            dict(
                                compatible=1,
                                identical=int(full == selected),
                                full_bytes=g["full_bytes"],
                                selected_bytes=size,
                                reduction20=int(5 * size <= 4 * g["full_bytes"]),
                            )
                        )
                        if pair in ("AB", "CD") and full == selected:
                            continue
                        c["informative"] += 1
                        left = full if pair[0] in "AC" else selected
                        right = full if pair[-1] in "AC" else selected
                        for t in ids:
                            d, j = data["jobs"][t]
                            a, b = (
                                sufficient(classify(j, ix, full))
                                for ix in (left, right)
                            )
                            c.update(dict(v3_left=a, v3_right=b))
                            members.append((t, d["family"], j))
                            for side in SIDES:
                                r = labels[arm, t][side]
                                x, y = (
                                    visible_references(r, ix, full)
                                    for ix in (left, right)
                                )
                                c[side + "_left"] += int(x)
                                c[side + "_right"] += int(y)
                                c[side + "_both"] += int(x and y)
                    n = len(members)
                    f = len({family for _, family, _ in members})
                    keys = "compatible identical informative full_bytes selected_bytes v3_left v3_right x_left x_right x_both y_left y_right y_both".split()
                    head = dict(
                        arm=arm, series=s, scope=scope, pair=pair, selector=method
                    )
                    rows.append(
                        dict(
                            **head,
                            tasks=n,
                            families=f,
                            **{k: c[k] for k in keys},
                            saved20=c["reduction20"] if pair in ("AB", "CD") else None
                        )
                    )
                    for side in SIDES:
                        for y in LABELS:
                            sub = [
                                v
                                for v in members
                                if labels[arm, v[0]][side]["outcome"] == y
                            ]
                            mf = len({family for _, family, _ in sub})
                            classes.append(
                                dict(
                                    **head,
                                    side=side,
                                    outcome=y,
                                    tasks=len(sub),
                                    families=mf,
                                    need_tasks=max(0, 20 - len(sub)),
                                    need_families=max(0, 5 - mf)
                                )
                            )
    return rows, classes


def availability(matrix, classes, agreements, forms, stats):
    out = []
    for r in matrix:
        key = (r["arm"], r["series"])
        a = next(row for row in agreements if (row["arm"], row["series"]) == key)
        n = r["tasks"]
        enough = n >= 20 and r["families"] >= 5
        reduction = (
            r["saved20"] * 5 >= 4 * r["compatible"]
            if r["saved20"] is not None and r["compatible"]
            else None
        )
        coverage = (
            all(
                r[k] * 10 >= 9 * n
                for k in (
                    "x_left",
                    "x_right",
                    "y_left",
                    "y_right",
                    "v3_left",
                    "v3_right",
                )
            )
            if n
            else None
        )
        raw_pass = a["need_outcome"] == 0 and a["need_raw"] == 0
        issues = []
        if not enough:
            issues.append("size")
        if reduction is False:
            issues.append("reduction")
        if coverage is False:
            issues.append("proof")
        if not raw_pass:
            issues.append("agreement")
        group = [
            x
            for x in classes
            if all(x[k] == r[k] for k in ("arm", "series", "scope", "pair", "selector"))
        ]
        check(len(group) == 6, "class gates")
        rare = any(x["need_tasks"] or x["need_families"] for x in group)
        form = any(
            x["status"] == "BLOCKED" for x in forms if (x["arm"], x["series"]) == key
        )
        alarms = sum(
            x["signal"]
            for x in stats
            if (x["arm"], x["series"]) == key and x["mode"] in r["pair"]
        )
        structural = sorted(
            {
                flag
                for x in stats
                if (x["arm"], x["series"]) == key and x["mode"] in r["pair"]
                for flag in x["flags"].split("|")
                if flag
            }
        )
        if alarms:
            issues.append("hint_review")
        if r["series"] == "K" and rare:
            issues.append("class_size")
        out.append(
            dict(
                **r,
                need_tasks=max(0, 20 - n),
                need_families=max(0, 5 - r["families"]),
                proof90=coverage,
                reduction80=reduction,
                agreement=raw_pass,
                class_size=not rare,
                forms_review=form,
                signals=alarms,
                structural_flags="|".join(structural),
                classification=(
                    "BLOCKED" if issues or rare or form or structural else "REVIEW"
                ),
                material="BLOCKED" if issues else "PILOT ONLY",
                blockers="|".join(issues)
            )
        )
    return out


def panel(data, labels, review):
    packets = {
        a: data["packets"] if a == "original" else rewrite(data, a) for a in FORMS
    }
    matrix, classes = matrices(data, labels, review, packets)
    hist, freq = diagnose(data, labels, packets)
    return dict(matrix=matrix, classes=classes, hist=hist, frequencies=freq)
