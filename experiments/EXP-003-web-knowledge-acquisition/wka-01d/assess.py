"""Reconcile the sealed v4-dev labels. Never import this evaluator in a dispatch process."""

from collections import Counter, defaultdict
from decimal import Decimal, InvalidOperation
import re

import blind
import finish
from guard import CUT, check, read, member, source, load, secure, sha, live
from inputs import bind_queue, fetch, question
from replay import table
from review_blind import FIELDS, compare
from semantics import (
    canonical,
    unit,
    text,
    number,
    moment,
    quantity,
    LEX,
    anchored,
    scan,
)
from review import refs
from review_rules import classification_gate

SIDES = ("x", "y")
SCOPES = [("original", s) for s in "FILK"] + [("which", "I"), ("confirmed", "I")]


def field_checks(d, j, q, blocks, row):
    """Check every field independently, even after an invalid or missing earlier field."""
    flags = set()

    def require(ok, *names):
        if not ok:
            flags.update(names)

    financial = j["series"] in ("F", "K")
    actual = j["assertion"] or {}
    gap = row["outcome"] == "insufficient"
    paths = [set(refs(j)), *[set(z["refs"]) for z in j.get("alternatives", [])]]
    used = row["refs"]
    require(row["outcome"] == j["outcome"], "outcome")
    mention = text(row["mention"])
    require(
        mention and mention == text(blocks[0]["text"] if financial else d["subject"]),
        "mention",
    )
    require(
        (
            row["subject_kind"] == "group"
            if financial
            else row["subject_kind"] != "unknown"
        ),
        "subject_kind",
    )
    require(
        not row["identifier"] and not row["namespace"] and row["identity_block"] == -1,
        "identifier",
        "namespace",
        "identity_block",
    )
    require(
        row["scope"] == "consolidated" if financial else row["scope"] != "unknown",
        "scope",
    )
    require(
        row["role"] in LEX["roles"][row["relation"]] and row["role"] != "unknown",
        "role",
    )
    observed = " ".join(blocks[i]["text"] for i in used if 0 <= i < len(blocks))
    require(
        len(used) == len(set(used)) and all(0 <= i < len(blocks) for i in used), "refs"
    )
    if row["reason"] == "absent":
        require(j.get("absence") and not used, "refs")
    else:
        require(any(p <= set(used) for p in paths), "refs")
    if financial:
        expected = table(d, j, blocks)
        require(expected["predicate"] == row["relation"], "relation")
        require(row["scale"] == expected["scale"], "scale")
        require(same_unit(row["unit"], "RUB"), "unit")
        require(row["observed_at"] == (actual.get("time") or ""), "observed_at")
        require(not row["event_at"], "event_at")
        require(not row["event_end"], "event_end")
        if row["condition"]:
            require(
                text(row["condition"]).casefold() in observed.casefold(), "condition"
            )
    else:
        require(
            row["relation"] in CUES
            and re.search(CUES[row["relation"]], observed.casefold()),
            "relation",
        )
        require(row["scale"] == "1", "scale")
        require(same_unit(row["unit"], actual.get("unit")), "unit")
        require(row["event_at"] == (actual.get("time") or ""), "event_at")
        require(not row["event_end"], "event_end")
        require(not row["observed_at"], "observed_at")
        require(not row["condition"], "condition")
    for name in ("event_at", "event_end", "observed_at"):
        try:
            moment(row[name])
        except (OverflowError, ValueError):
            flags.add(name)
    if not gap:
        require(row["modality"] == actual.get("modality"), "modality")
        require(
            row["polarity"] == ("positive" if financial else actual.get("polarity")),
            "polarity",
        )
    if j["series"] == "K":
        require(same_value(row["proposed"], j["proposed"]), "proposed")
    elif row["outcome"] == "refuted":
        require(anchored(row["proposed"], q), "proposed")
    else:
        require(not row["proposed"], "proposed")
    if gap:
        require(row["focus"] == -1, "focus")
        require(not row["value"], "value")
        require(bool(row["missing"]), "missing")
        require(bool(row["reason"]), "reason")
        require(row["qualifier"] == "unavailable", "qualifier")
        try:
            scan(row, len(blocks))
        except ValueError:
            flags.update(("checked", "coverage", "method"))
    else:
        pos = row["focus"]
        require(pos in used and 0 < pos < len(blocks), "focus")
        require(
            0 < pos < len(blocks)
            and anchored(row["value"], blocks[pos]["text"])
            and same_value(row["value"], j.get("actual") or actual.get("value")),
            "value",
        )
        for field in ("reason", "missing", "coverage", "method", "checked"):
            require(not row[field], field)
        if financial:
            require(row["qualifier"] == "exact", "qualifier")
    require(not row["upper"] or anchored(row["upper"], observed), "upper")
    try:
        quantity(row)
    except (ValueError, InvalidOperation):
        flags.add("qualifier")
    check(flags <= set(FIELDS), "review categories")
    return sorted(flags)


# Concrete event predicates require a corresponding lexical cue within one cited path.
CUES = {
    "sale": r"прода|реализу",
    "supply": r"поста[вщ]",
    "purchase": r"закуп|приобр[её]",
    "operation": r"использ|эксплуат|работа[ею]т на",
    "deployment": r"внедр|установ",
    "start": r"запус|запущ|нача|введ[её]|ввел|вв[её]л|откры",
    "completion": r"заверш|окончен",
    "production": r"произво|выпус|изготов",
    "investment": r"инвест|влож",
    "capacity": r"мощност|производительност",
    "vacancy": r"ваканси",
    "staff": r"сотруд|персонал|человек|работник|рабочих мест",
    "location": r"наход|располож|территор|город|район|област",
    "creation": r"созда|основа|образова",
    "participation": r"участв|участи",
    "name": r"назыв|назван|наименова|имен[иуе]",
}


def scope_items(data, series):
    return [(t, d, j) for t, (d, j) in data["jobs"].items() if j["series"] == series]


def read_complete():
    """No partial peeking. Validate every seal, quota, packet and session before any label."""
    check(
        finish.END.is_file() and read(secure(finish.END))["reason"] == "complete",
        "sealed completion required",
    )
    items, logs = finish.audit()
    data = fetch()
    check(items == bind_queue(data["docs"]), "order mismatch")
    expected = Counter(range(-2, blind.CALLS))
    sent = Counter(i for _, i, e, _ in logs if e["sent"])
    check(
        sent == expected
        and all(e["status"] == "ok" for _, _, e, _ in logs if e["sent"]),
        "missing or repeated submission",
    )
    check(
        [e["attempt"] for _, _, e, _ in logs] == list(range(1, len(logs) + 1)),
        "attempt order",
    )
    slices = defaultdict(Counter)
    labels = defaultdict(dict)
    marker, private = read(secure(blind.RUN / "canary.json"))
    for segment, i, event, path in logs:
        arm, s, side = (
            ("probe", "synthetic", "control")
            if i < 0
            else (items[i]["arm"], items[i]["series"], items[i]["side"])
        )
        c = slices[segment, arm, s, side]
        c["attempts"] += 1
        c["elapsed_ms"] += round(event["elapsed"] * 1000)
        c["submitted_ms"] += round(event["seconds"] * 1000)
        c["warnings"] += event["events"].get("warning", 0)
        if not event["sent"]:
            check(
                event["usage"] is None and not path and not event["completed"],
                "no-send evidence",
            )
            c["no_send"] += 1
            continue
        raw = (
            blind.synthetic(marker, i == -1)
            if i < 0
            else blind.get_packet(i, items[i])[0]
        )
        payload = blind.packet(raw)
        body = secure(path).read_bytes()
        check(
            sha(body) == event["answer_sha"]
            and private.encode() not in body
            and (i == -2 or marker.encode() not in body),
            "isolation canary",
        )
        parsed = blind.parse(body, payload)
        usage = event["usage"]
        c.update(
            dict(
                calls=1,
                labels=len(parsed),
                input_bytes=len(raw),
                answer_bytes=len(body),
                input_tokens=usage["inputTokens"],
                cached=usage["cachedInputTokens"],
                output_tokens=usage["outputTokens"],
                total=usage["totalTokens"],
            )
        )
        if i < 0:
            check(
                len(parsed) == 1
                and parsed[0]["value"] == "12"
                and parsed[0]["outcome"] == "supported"
                and set(parsed[0]["refs"]) == {0, 1}
                and parsed[0]["focus"] == 1,
                "probe",
            )
            continue
        check(
            side == SIDES[i % 2] and items[i]["keys"] == items[i ^ 1]["keys"][::-1],
            "order reversal",
        )
        for k, q, a in zip(items[i]["keys"], payload["questions"], parsed, strict=True):
            d, j = data["jobs"][k]
            check(
                j["series"] == s
                and q == question(j["requirement"], arm)
                and side not in labels[(arm, k)]
                and payload["subject"] == d["subject"],
                "label identity",
            )
            labels[(arm, k)][side] = a
    check(
        len(labels) == 640 and all(set(a) == set(SIDES) for a in labels.values()),
        "coverage",
    )
    keys = "attempts calls no_send labels elapsed_ms submitted_ms input_bytes answer_bytes input_tokens cached output_tokens total warnings".split()
    costs = [
        dict(segment=g, arm=a, series=s, side=b, **{k: c[k] for k in keys})
        for (g, a, s, b), c in sorted(slices.items())
    ]
    state = finish.status()
    check(
        state["dev_ok"] == state["dev_sent"] == 364
        and state["probe_ok"] == 2
        and not state["pending"]
        and state["tokens"] == sum(c["total"] for c in costs)
        and state["attempts"] == len(logs),
        "accounting",
    )
    live()
    return data, labels, costs, state


def same_value(a, b):
    if a is None or b is None:
        return False

    def clean(v):
        return text(str(v)).casefold().strip(' «»".')

    x, y = clean(a), clean(b)
    try:
        return Decimal(x.replace(",", ".")) == Decimal(y.replace(",", "."))
    except InvalidOperation:
        return bool(x) and x == y


def same_unit(a, b):
    if text(a or "") == text(b or ""):
        return True
    try:
        return unit(a or "") == unit(b or "")
    except ValueError:
        return False


def recheck_table(d, j, blocks, row):
    """Cross-check both readers independently on all cells, including every gap."""
    expected = table(d, j, blocks)
    if text(row["mention"]) != text(blocks[0]["text"]):
        return "reporting_subject"
    if row["scale"] != expected["scale"] or unit(row["unit"]) != "RUB":
        return "reporting_unit"
    if (
        row["relation"] != expected["predicate"]
        or row["subject_kind"] != "group"
        or row["scope"] != "consolidated"
    ):
        return "reporting_scope"
    if row["event_at"] or row["event_end"]:
        return "reporting_time"
    if j["series"] == "K":
        if not same_value(row["proposed"], j["proposed"]):
            return "proposal"
    elif row["proposed"]:
        return "proposal"
    if j["outcome"] == "insufficient":
        if (
            row["reason"] != "period"
            or row["missing"] not in ("period", "date", "observed_at", "time")
            or row["observed_at"]
        ):
            return "period_gap"
        return "supported_gap"
    if (
        row["modality"] != "actual"
        or row["polarity"] != "positive"
        or row["observed_at"] != j["assertion"]["time"]
    ):
        return "observation_semantics"
    if number(row["value"], row["scale"])[0] != expected["value"]["lower"]:
        return "observed_value"
    return "supported_cell"


def recheck_article(d, j, blocks, row):
    """A cue can veto a weak binding, but is never an independent positive label."""
    if row["outcome"] == "refuted":
        return "unresolved_contradiction"
    if row["outcome"] == "insufficient":
        return "unresolved_gap_field"
    a = j["assertion"]
    if not a or not same_value(row["value"], a["value"]):
        return "value_or_precision"
    if not same_unit(row["unit"], a.get("unit")) or row["scale"] != "1":
        return "unit_or_scale"
    if text(row["mention"]) != text(d["subject"]) or row["subject_kind"] not in (
        "local",
        "entity",
    ):
        return "subject_or_scope"
    # A missing or ambiguous period cannot be inferred from a publication date.
    if (
        (a.get("time") or "") != row["event_at"]
        or row["event_end"]
        or row["observed_at"]
    ):
        return "time_binding"
    if (
        a["modality"] not in ("actual", "plan", "ongoing", "offer")
        or a["modality"] != row["modality"]
        or a["polarity"] != row["polarity"]
    ):
        return "modality_or_polarity"
    if row["condition"] or row["proposed"]:
        return "qualification"
    body = " ".join(blocks[i]["text"] for i in row["refs"] if i != 0).casefold()
    if row["relation"] not in CUES or not re.search(CUES[row["relation"]], body):
        return "relation_review"
    if row["qualifier"] not in ("exact", "text"):
        return "limit_review"
    if row["qualifier"] == "exact" and re.search(
        r"(?:до|свыше|менее|более)\s+" + re.escape(row["value"]), body
    ):
        return "limit_review"
    # The raw v3 article assertions repeated the question as the predicate. A cue alone
    # cannot independently certify participant role and scope for a new semantic gold.
    return "article_candidate"


PASS = {"supported_cell", "supported_gap", "article_candidate"}


def classify_one(d, j, q, blocks, row):
    changed = row["outcome"] != j["outcome"]
    try:
        v = canonical(d["doc"], row, q)
    except (ValueError, OverflowError) as exc:
        return "class_changed" if changed else "contract:" + str(exc), None
    if changed:
        return "class_changed", v
    paths = [set(refs(j)), *[set(z["refs"]) for z in j.get("alternatives", [])]]
    if row["reason"] == "absent":
        if not j.get("absence"):
            return "new_absence", v
    elif not any(path <= set(row["refs"]) for path in paths):
        return "new_proof_path", v
    if v["identity_candidate"] is not None:
        return "identity_review", v
    if j["series"] in ("F", "K"):
        reason = recheck_table(d, j, blocks, row)
    else:
        reason = recheck_article(d, j, blocks, row)
    return reason, v


def pair_check(d, j, q, blocks, sides):
    """Frozen agreement, then a separate conservative review. No post-hoc switching sides."""
    compared = compare(d["doc"], j, q, sides["x"], sides["y"])
    evaluated = {side: classify_one(d, j, q, blocks, sides[side]) for side in SIDES}
    verdicts = {side: v[0] for side, v in evaluated.items()}
    checks = {side: field_checks(d, j, q, blocks, sides[side]) for side in SIDES}
    if not compared["outcome"]:
        reason = "different_class"
    elif not compared["normalized"]:
        reason = "validation" if compared["errors"] else "different_semantics"
    elif any(v not in PASS for v in verdicts.values()):
        reason = "review:" + next(v for v in verdicts.values() if v not in PASS)
    elif any(checks.values()):
        reason = "field_review"
    else:
        reason = "retain"
    return dict(
        **compared,
        side_checks=verdicts,
        flags=checks,
        decision=reason,
        retained=reason == "retain",
        canonical={side: v[1] for side, v in evaluated.items()}
    )


def evaluate(data, labels):
    reviews = load(member(source(), "evaluator/review.json"))
    records = {}
    summaries = []
    fields = []
    confusion = []
    exclusions = []
    categories = []
    transitions = []
    gates = []
    for arm, s in SCOPES:
        counts = Counter()
        misses = Counter()
        outcomes = Counter()
        decisions = Counter()
        checks = Counter()
        sample = scope_items(data, s)
        for t, d, j in sample:
            sides = labels[arm, t]
            q = question(j["requirement"], arm)
            compared = pair_check(d, j, q, data["blocks"][d["id"]], sides)
            records[arm, t] = compared
            counts.update(
                dict(
                    outcome=compared["outcome"],
                    raw=compared["raw"],
                    normalized=compared["normalized"],
                    retained=compared["retained"],
                    invalid=bool(compared["errors"]),
                    gained_norm=compared["normalized"] and not compared["raw"],
                    lost_norm=compared["raw"] and not compared["normalized"],
                    old_outcome="outcome" not in reviews[t]["errors"],
                    old_complete=not reviews[t]["errors"],
                    x_matches_v3=sides["x"]["outcome"] == j["outcome"],
                    y_matches_v3=sides["y"]["outcome"] == j["outcome"],
                )
            )
            misses.update(compared["changed"])
            outcomes[j["outcome"], sides["x"]["outcome"], sides["y"]["outcome"]] += 1
            decisions[compared["decision"]] += 1
            checks.update(
                (side, result) for side, result in compared["side_checks"].items()
            )
        n = len(sample)
        summaries.append(
            dict(
                arm=arm,
                series=s,
                n=n,
                families=len({d["family"] for t, d, j in sample}),
                **counts,
                need_outcome=max(0, (95 * n + 99) // 100 - counts["outcome"]),
                need_raw=max(0, (90 * n + 99) // 100 - counts["raw"]),
                excluded=n - counts["retained"]
            )
        )
        for k in FIELDS:
            fields.append(
                dict(
                    arm=arm,
                    series=s,
                    field=k,
                    n=n,
                    agree=n - misses[k],
                    disagree=misses[k],
                    review_required=misses[k] >= 2,
                    reviewed_pairs=n,
                    flagged_x=sum(
                        k in records[arm, t]["flags"]["x"] for t, d, j in sample
                    ),
                    flagged_y=sum(
                        k in records[arm, t]["flags"]["y"] for t, d, j in sample
                    ),
                    withheld_with_mismatch=sum(
                        k in records[arm, t]["changed"]
                        and not records[arm, t]["retained"]
                        for t, d, j in sample
                    ),
                )
            )
        for (v, x, y), m in sorted(outcomes.items()):
            confusion.append(dict(arm=arm, series=s, legacy=v, x=x, y=y, n=m))
        for code, m in sorted(decisions.items()):
            exclusions.append(dict(arm=arm, series=s, decision=code, n=m))
        for (side, reason), m in sorted(checks.items()):
            categories.append(dict(arm=arm, series=s, side=side, reason=reason, n=m))
        for side in SIDES:
            for layer in (
                ["visible"] if arm == "original" else ["visible", "embedded"]
            ):
                cases = [
                    dict(
                        requirement=question(
                            j["requirement"], "original" if layer == "embedded" else arm
                        ),
                        outcome=labels[arm, t][side]["outcome"],
                    )
                    for t, d, j in sample
                ]
                gate = classification_gate(cases)
                gates.append(
                    dict(
                        arm=arm,
                        series=s,
                        side=side,
                        layer=layer,
                        n=n,
                        missing="|".join(gate["missing"]),
                        single_class_forms=len(gate["hints"]),
                        affected=sum(sum(v.values()) for v in gate["hints"].values()),
                        status=gate["status"],
                    )
                )
        for measure in ("outcome", "raw", "normalized", "retained"):

            def old(t):
                if arm != "original":
                    return records["original", t][measure]
                return (
                    ("outcome" not in reviews[t]["errors"])
                    if measure == "outcome"
                    else not reviews[t]["errors"]
                )

            cells = Counter((old(t), records[arm, t][measure]) for t, d, j in sample)
            transitions.append(
                dict(
                    arm=arm,
                    series=s,
                    measure=measure,
                    reference="legacy" if arm == "original" else "original",
                    n=n,
                    both=cells[True, True],
                    lost=cells[True, False],
                    gained=cells[False, True],
                    neither=cells[False, False],
                )
            )
    return records, dict(
        agreement=summaries,
        fields=fields,
        confusion=confusion,
        decisions=exclusions,
        rechecks=categories,
        transitions=transitions,
        gates=gates,
    )


def local_ledger(data, labels, records):
    rows = []
    for (arm, t), review in records.items():
        d, j = data["jobs"][t]
        rows.append(
            dict(
                arm=arm,
                parent=t,
                version=d["doc"]["version_id"],
                question=question(j["requirement"], arm),
                representation=d["doc"]["representation"]["sha256"],
                access=d["doc"]["source"]["rights"],
                attribution=d["doc"]["source"]["attribution"],
                published=d["doc"]["source"]["published_at"],
                as_of=CUT,
                series=j["series"],
                raw=labels[arm, t],
                audit=review,
            )
        )
    live()
    return rows
