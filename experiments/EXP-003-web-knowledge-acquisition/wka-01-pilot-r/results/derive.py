"""Private evidence adjudication. Export only per-group and per-family counts."""

from collections import Counter, defaultdict
from private import (
    BASE,
    EVAL,
    QUEUE,
    SCORES,
    STEM,
    VOTES,
    attest,
    check,
    digest,
    dump,
    elapsed,
    read,
    resume,
    review_input,
    run,
    s,
    sha,
)
from evaluate import PROOF, adjudicate, outcome
from routing import restrict
import metrics as m


def evaluate(row, review, cases):
    a, gold, initial = row["answer"], row["gold"], row["raw"]
    key = row.get("review")
    if key:
        case = cases[key]
        note = review[key]
        check(note["binding"] == sha(dump(case)), "review binding")
        errors = adjudicate(initial, note, a, row["loc"], gold)
        extra = note["extra"]
        check(
            (not extra and note["caveat"] != "upper_effect")
            or extra == ["context"]
            and note["caveat"] == "upper_effect"
            and a["relation"] == "measured_effect"
            and a["decision"] == "supported",
            "unregistered effect review",
        )
        disputed = note["caveat"] == "reference_effect"
        if disputed:
            check(
                errors == ["decision"]
                and a["decision"] == "insufficient"
                and gold["outcome"] == "supported",
                "unexpected contested reference",
            )
    else:
        check(
            gold["series"] == "F" and not initial and not row["flags"], "review missing"
        )
        errors, extra, disputed = [], [], False
    # A valid ID must have its own attached citation. In this cohort there are no
    # explicit IDs. Keep reading, attachment, and proof as separate diagnostics.
    id_defect = a["identity"] == "explicit" and any(
        x.startswith("identity_") for x in row["flags"]
    )
    strict = sorted(set(errors + extra + (["subject"] if id_defect else [])))
    guarded = restrict(a, row["flags"])
    after = list(strict)
    if guarded != a:
        # Only clear a subject error if the v2 subject test now succeeds.
        from evaluate import compare

        if "subject" not in compare(guarded, gold, row["loc"], row["req"]):
            after.remove("subject")
    alternate = gold
    if disputed:
        alternate = dict(gold, kind="natural", outcome="insufficient", assertion=None)
    sources = {
        "automatic": (a, gold, initial),
        "v2": (a, gold, errors),
        "strict": (a, gold, strict),
        "guarded": (guarded, gold, after),
        "sensitivity": (a, alternate, [] if disputed else strict),
    }
    result = {}
    for view, (answer, target, defects) in sources.items():
        score = outcome(answer, target, defects)
        score.update(
            reading=not (set(defects) - PROOF - ({"subject"} if id_defect else set())),
            evidence=not set(defects).intersection(PROOF),
            identity=not id_defect or answer != a,
        )
        result[view] = score
    return result


def costs(logs):
    used = [r["usage"] for r in logs if r["sent"]]
    check(all(used), "missing counters")
    return dict(
        attempts=len(logs),
        calls=len(used),
        completed=sum(r["completed"] for r in logs),
        input=sum(u["inputTokens"] for u in used),
        cached=sum(u["cachedInputTokens"] for u in used),
        output=sum(u["outputTokens"] for u in used),
        tokens=sum(u["totalTokens"] for u in used),
        process_ms=sum(round(r["elapsed"] * 1000) for r in logs),
        turn_ms=sum(round(r["seconds"] * 1000) for r in logs),
        failed_ms=sum(round(r["elapsed"] * 1000) for r in logs if not r["sent"]),
        wait_ms=5000 * sum(r["attempt"] > 1 for r in logs),
        route_ns=0,
    )


def answers(g, mode, view):
    active = mode if mode != "H" or "H" in g["modes"] else "C"
    return [r["scores"][view] for r in g["modes"][active].values()]


def dcounts(scores):
    errors = Counter(e for r in scores for e in r["errors"])
    return dict(
        n=len(scores),
        correct=sum(r["proved"] for r in scores),
        semantic=sum(r["semantic"] for r in scores),
        reading=sum(r["reading"] for r in scores),
        evidence=sum(r["evidence"] for r in scores),
        identity=sum(r["identity"] for r in scores),
        fully_wrong=int(not any(r["proved"] for r in scores)),
        shared=max(errors.values(), default=0),
        direct=sum(bool(r["truth"]) for r in scores),
        confirmed=sum(bool(r["truth"]) and r["proved"] for r in scores),
        errors=dict(errors),
        confusion=dict(Counter(r["expected"] + "_" + r["prediction"] for r in scores)),
    )


def delta(left, right):
    changes = Counter(won=0, lost=0, new_false=0)
    for x, y in zip(left, right, strict=True):
        check(
            (x["truth"], x["expected"]) == (y["truth"], y["expected"]),
            "unpaired answers",
        )
        changes["won"] += int(y["proved"] and not x["proved"])
        changes["lost"] += int(x["proved"] and not y["proved"])
        changes["new_false"] += int(
            x["expected"] != "supported"
            and x["prediction"] != "supported"
            and y["prediction"] == "supported"
        )
    return dict(changes)


def group(g):
    counts = {k: costs(v) for k, v in g["logs"].items()}
    # H includes the original C, the measured route and all fresh H deliveries.
    h = counts.get("H", {})
    counts["H"] = {k: v + h.get(k, 0) for k, v in counts["C"].items()}
    counts["H"]["route_ns"] = g["elapsed_ns"]
    result = {k: g[k] for k in ("pair", "family", "rank", "series", "order", "reasons")}
    result.update(
        n=len(g["modes"]["A"]),
        repeated="H" in g["modes"],
        extra_calls=h.get("calls", 0),
        costs=counts,
        views={},
    )
    for v in m.VIEWS:
        scores = {k: answers(g, k, v) for k in m.MODES}
        result["views"][v] = dict(
            sides={k: dcounts(rows) for k, rows in scores.items()},
            transitions={x + y: delta(scores[x], scores[y]) for x, y in m.PAIRS},
        )
    return result


def fact_keys(rows, criterion):
    reference = {r["truth"] for r in rows if r["truth"]}
    found = [r["found"] for r in rows if r["found"]]
    correct = {r["truth"] for r in rows if r["truth"] and r[criterion]}
    check(correct <= set(found) and correct <= reference, "candidate drift")
    counts = dict(
        tp=len(correct),
        fp=len(set(found) - correct),
        fn=len(reference - correct),
        duplicates=len(found) - len(set(found)),
        direct=sum(bool(r["truth"]) for r in rows),
    )
    return counts, correct


def family_counts(groups):
    views = {}
    for view in m.VIEWS:
        scores = {
            k: [row for g in groups for row in answers(g, k, view)] for k in m.MODES
        }
        combined = {}
        for metric in ("semantic", "proved"):
            values = {k: fact_keys(rows, metric) for k, rows in scores.items()}
            combined[metric] = dict(
                sides={k: v[0] for k, v in values.items()}, changes={}
            )
            for x, y in m.PAIRS:
                before, after = values[x][1], values[y][1]
                combined[metric]["changes"][x + y] = dict(
                    won=len(after - before),
                    lost=len(before - after),
                    common=len(before & after),
                )
        views[view] = combined
    return views


def split_counts(groups):
    families = defaultdict(list)
    for g in groups:
        families[g["family"]].append(g)
    totals = family_counts(groups)
    receipts = {str(f): family_counts(rows) for f, rows in families.items()}
    for view in m.VIEWS:
        for score in ("semantic", "proved"):
            for mode in m.MODES:
                for key, value in totals[view][score]["sides"][mode].items():
                    check(
                        sum(
                            r[view][score]["sides"][mode][key]
                            for r in receipts.values()
                        )
                        == value,
                        "cross-family duplicate",
                    )
    return receipts


def technical(groups):
    logs = [r for g in groups for rows in g["logs"].values() for r in rows]
    entries = [
        row for g in groups for items in g["modes"].values() for row in items.values()
    ]
    classified = Counter(r["status"] for r in logs)
    first_end = read(s.SEAL)["at"]
    next_start = read(resume.REG)["time"]
    a = elapsed(read(s.FREEZE)["time"], first_end)
    b = elapsed(next_start, read(resume.SEAL)["at"])
    return dict(
        **costs(logs),
        statuses=classified,
        first_ms=a,
        second_ms=b,
        paused_ms=elapsed(first_end, next_start),
        first_quota=max(r.get("quota", 0) for r in run.logs(resume.PREVIOUS)),
        second_quota=max(r.get("quota", 0) for r in run.logs(resume.LOG)),
        warnings=sum(r["events"].get("warning", 0) for r in logs),
        echoes=sum(r.get("echo") == r["request_sha"] for r in logs),
        sessions=len({r["session_sha"] for r in logs if r["sent"]}),
        events=Counter(
            t for r in logs for method, t in r["items"] if method == "item/completed"
        ),
        meter_failures=sum(
            "account/rateLimits/read: -32603" in r["errors"] for r in logs
        ),
        entries=len(entries),
        extras=sum(sum(g["extras"].values()) for g in groups),
        citations=Counter(hit["match"] for e in entries for hit in e["loc"]),
        identity=Counter(e["answer"]["identity"] for e in entries),
        changed_by_guard=sum(
            e["scores"]["strict"] != e["scores"]["guarded"] for e in entries
        ),
        ambiguous_effect=sum(
            e["scores"]["strict"] != e["scores"]["v2"] for e in entries
        ),
        changed_reference=sum(
            e["scores"]["sensitivity"] != e["scores"]["strict"] for e in entries
        ),
        changed_by_review=sum(
            set(e["scores"]["v2"]["errors"]) != set(e["raw"]) for e in entries
        ),
        reviewed=sum("review" in e for e in entries),
        alternate=sum(
            "context" in e["raw"] and "context" not in e["scores"]["v2"]["errors"]
            for e in entries
        ),
        identity_only_groups=sum(
            bool(g["reasons"]) and all(x.startswith("identity_") for x in g["reasons"])
            for g in groups
        ),
        effects_on_gaps=sum(
            e["answer"]["decision"] == "insufficient"
            and bool(e["answer"]["effect_evidence"]["quote"])
            for e in entries
        ),
    )


def calculate(write=False):
    groups, cases = review_input()
    review = read(VOTES)
    check(review["input"] == digest(QUEUE), "changed review")
    by_key = {r["key"]: r for entries in cases.values() for r in entries}
    check(set(by_key) == set(review["votes"]), "missing vote")
    details = {}
    for g in groups:
        for mode, rows in g["modes"].items():
            for i, row in enumerate(rows.values(), 1):
                row["scores"] = evaluate(row, review["votes"], by_key)
                key = f"{g['pair']:02d}-{mode}-{i}"
                details[key] = dict(
                    slots=row["scores"],
                    answer=sha(dump(row["answer"])),
                    raw=row["raw"],
                    review=row.get("review"),
                    loc=row["loc"],
                    version=row["req"]["version"],
                    representation=row["sha"],
                    task=row["task"]["id"],
                )
    check(len(details) == 564, "answer count")
    attest(
        SCORES, dict(queue=digest(QUEUE), votes=digest(VOTES), details=details), write
    )
    payload = dict(
        schema="wka-r-counts/1",
        technical=technical(groups),
        groups=[group(g) for g in groups],
        facts=dict(
            plan=split_counts(groups),
            diagnostic=split_counts(groups[:7]),
            remainder=split_counts(groups[7:]),
        ),
    )
    attest(BASE / (STEM + "-counts.json"), payload, write)
    files = m.render(payload)
    for suffix, raw in files.items():
        attest(BASE / (STEM + suffix), raw, write)
    attest(
        EVAL / "seal.json",
        dict(
            parent=digest(s.SEAL),
            segment=digest(resume.SEAL),
            queue=digest(QUEUE),
            votes=digest(VOTES),
            scores=digest(SCORES),
            counts=digest(BASE / (STEM + "-counts.json")),
            tables={k: sha(v) for k, v in files.items()},
        ),
        write,
    )
    return payload


if __name__ == "__main__":
    import sys

    check(sys.argv[1:] in ([], ["--export"]), "usage")
    result = calculate(bool(sys.argv[1:]))
    print("Post-seal replay OK", result["technical"])
