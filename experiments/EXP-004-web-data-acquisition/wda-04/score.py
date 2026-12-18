"""Reference-only, one-position scoring. Never imported by the working process."""

from collections import Counter, defaultdict

from common import FIELDS, dump, lines, load, require, sha
from packet import PROFILES, fetch
from reopen import reopen


def overlap(a, b):
    l, t, r, d = a
    x, y, u, v = b
    intersection = max(0, min(r, u) - max(l, x)) * max(0, min(d, v) - max(t, y))
    return intersection / ((r - l) * (d - t) + (u - x) * (v - y) - intersection)


def same_place(truth, found):
    if truth.get("pos") != found.get("pos") or truth["text"] != found.get(
        "text", found.get("quote")
    ):
        return False
    if "path" in truth:
        return truth["path"] == found.get("path")
    return (
        truth["page"] == found.get("page")
        and overlap(truth["box"], found["box"]) >= 0.8
    )


def position(target):
    return (target["table"], target["row"], target["col"])


def first_loss(target, packet, parser_reason):
    """Determine A eligibility from the sealed source map, without any field result."""
    if packet is None:
        return parser_reason or "parse_failed"
    t, r, c = position(target)
    src = next(
        (v for v in packet["rows"] if v["address"].endswith(f"#row-{t}-{r}")), None
    )
    if not src:
        return "row_unavailable"
    hits = defaultdict(list)
    for expected in target["context"]:
        found = [b for b in src["blocks"] if same_place(expected, b)]
        if len(found) != 1:
            return "source_" + expected["role"]
        hits[expected["role"]].append(found[0])
    if len(hits["quantity"]) != 1 or hits["quantity"][0]["pos"] != [t, r, c]:
        return "cell_position"
    q = hits["quantity"][0]
    if set(q["headers"]) != {b["id"] for b in hits["metric_raw"]}:
        return "header_relation"
    related = [*hits["model"], q, *hits["year"], *hits["unit"]]
    if {ref for b in related for ref in b.get("notes", [])} != {
        b["id"] for b in hits["notes"]
    }:
        return "note_relation"
    return None


def same_evidence(target, field, role):
    remaining = list(field["evidence"])
    for ref in target["context"]:
        if role != "quantity" and ref["role"] != role:
            continue
        for i, got in enumerate(remaining):
            if got["role"] == ref["role"] and same_place(ref, got):
                del remaining[i]
                break
        else:
            return False
    return not remaining


def correctness(target, row, template):
    fs = row["fields"]
    unit = template["units"][target["unit"]]
    bits = {}
    for role in FIELDS:
        actual = fs[role]
        value = unit if role == "unit" else target[role]
        bits[role] = actual["value"] == value and same_evidence(target, actual, role)
    # An incorrect indicator/year names a different observation, even if its
    # numeric payload happens to equal this one.
    if (
        fs["metric_raw"]["value"] != target["metric_raw"]
        or fs["year"]["value"] != target["year"]
    ):
        return dict.fromkeys(FIELDS, False)
    return bits


def count(stats, correct, issued):
    for k in (*FIELDS, "observation"):
        if all(correct.values()) if k == "observation" else correct[k]:
            stats[k]["tp"] += 1
        else:
            stats[k]["fn"] += 1
            if issued:
                stats[k]["fp"] += 1


def version(meta, packet, ans, template, op, audit, digital_part=False):
    """B includes parse failures. A drops only the explicitly unavailable positives."""
    truth = meta["observations"]
    require(
        meta["version"] == op["version"] and op["kind"] == meta["format"],
        "reference_version",
    )
    if (digital_part or op["profile"] == "E03") and op["kind"] == "mixed":
        truth = [g for g in truth if g["page"] == 1]
    positive = [g for g in truth if g["reason"] is None]
    negative = [g for g in truth if g["reason"] is not None]
    require(len({position(g) for g in positive}) == len(positive), "duplicate_positive")
    answer = ans["full"]["rows"] if ans else []
    issued = defaultdict(list)
    refused = defaultdict(list)
    for row in answer:
        if digital_part and row["fields"]["quantity"]["evidence"][0].get("page") != 1:
            continue
        require(
            row["version_id"] == meta["version"] and row["profile"] == op["profile"],
            "prediction_version",
        )
        (refused if row["decision"] == "abstain" else issued)[
            tuple(row["position"])
        ].append(row)

    notes = []
    failures = []
    candidates = Counter()
    stats = {
        s: {k: Counter(tp=0, fp=0, fn=0) for k in (*FIELDS, "observation")}
        for s in ("A", "B")
    }
    rejected = 0
    silent = 0
    explain = 0
    wrong_auto = 0
    for g in negative:
        p = position(g)
        if not issued[p] and ans and packet is not None and audit:
            if not refused[p]:
                silent += 1
                continue
            rejected += 1
            explain += any(r["reason"] == g["reason"] for r in refused[p])
    for g in positive:
        p = position(g)
        lost = first_loss(g, packet, op["parser_reason"])
        if len(issued[p]) > 1:
            issued[p].sort(
                key=lambda v: (-sum(correctness(g, v, template).values()), dump(v))
            )
        row = issued[p].pop(0) if issued[p] else None
        bits = (
            correctness(g, row, template)
            if row and audit
            else dict.fromkeys(FIELDS, False)
        )
        if not lost:
            count(stats["A"], bits, row is not None)
        count(stats["B"], bits, row is not None)
        exact = all(bits.values())
        if exact:
            candidates[row["decision"]] += 1
        else:
            if row and row["decision"] == "automatic":
                wrong_auto += 1
            reason = lost or op["error"] or ("reopen" if not audit else None)
            if not reason:
                if row:
                    reason = "incorrect_" + next(k for k in FIELDS if not bits[k])
                else:
                    reason = refused[p][0]["reason"] if refused[p] else "no_field"
            failures.append(dict(position=p, reason=reason))
        notes.append(
            dict(
                position=p,
                in_A=lost is None,
                match=exact,
                issued=row["decision"] if row else None,
                fields=bits,
            )
        )
    for p, extra in issued.items():
        for row in extra:
            # A spurious output never becomes a true positive by matching the
            # same position a second time, or by falling outside all labels.
            wrong_auto += row["decision"] == "automatic"
            for k in (*FIELDS, "observation"):
                stats["A"][k]["fp"] += 1
                stats["B"][k]["fp"] += 1
            failures.append(dict(position=p, reason="spurious"))
    cs = stats["B"]["observation"]
    return dict(
        kind=op["kind"],
        profile=op["profile"],
        id=op["id"],
        stats=stats,
        positives=len(positive),
        negatives=len(negative),
        explicit_refusals=rejected,
        silent=silent,
        correct_refusals=explain,
        explained=explain,
        wrong_auto=wrong_auto,
        automatic=candidates["automatic"],
        manual=candidates["candidate"],
        positives_document=int(bool(positive)),
        complete_document=int(bool(positive) and not cs["fp"] and not cs["fn"]),
        failures=failures,
        observations=notes,
    )


def evaluate(path, gold, manifest, templates):
    ops = lines(path / "operations.jsonl")
    attempts = lines(path / "parser.jsonl")
    receipts = lines(path / "reopen.jsonl")
    checks = {r["index"]: r for r in receipts}
    raw = load(path / "answers.json.gz")
    require(
        len(attempts) == len(manifest)
        and set(gold) == set(manifest) == {x["id"] for x in attempts},
        "task_denominator",
    )
    parsed = {x["id"]: x for x in attempts}
    require(
        Counter((op["id"], op["profile"]) for op in ops)
        == Counter((i, p) for i, m in manifest.items() for p in PROFILES[m["kind"]]),
        "missing_profile",
    )
    require(
        len(checks) == len(receipts)
        and set(checks) == {i for i, ans in enumerate(raw) if ans is not None},
        "reopen_count",
    )
    details = []
    for i, (op, ans) in enumerate(zip(ops, raw, strict=True)):
        require(op["index"] == i, "operation_index")
        record = fetch(path, op["address"]) if op["address"] else None
        task = manifest[op["id"]]
        origin = parsed[op["id"]]
        require(
            op["version"] == task["sha256"] == origin["version"]
            and op["kind"] == task["kind"] == origin["kind"]
            and op["address"] == origin.get("address")
            and op["parser_reason"] == origin["reason"],
            "task_binding",
        )
        require(not origin["network"] and origin["remaining"] == 0, "parser_safety")
        for cost in [op.get("extract"), checks.get(i, {}).get("cost")]:
            if cost:
                require(
                    not cost["remaining"]
                    and cost["processes"] == 1
                    and set(cost["denied"]) <= {"socket.bind", "subprocess.Popen"},
                    "job_safety",
                )
        valid = {}
        expanded = False
        repeat = None
        reopened = links = 0
        if ans:
            require(set(ans) == {"full", "initial", "extend"}, "phases")
            for phase, val in ans.items():
                require(sha(dump(val)) == op["outputs"][phase], "output_hash")
                receipt = checks[i].get("reopened", {}).get(phase, {})
                try:
                    current = reopen(
                        record,
                        val["rows"],
                        templates["initial" if phase == "initial" else "both"],
                    )
                except (ValueError, KeyError, TypeError):
                    valid[phase] = False
                else:
                    valid[phase] = receipt == current
                    if phase == "full":
                        reopened = current["rows"]
                        links = current["links"]
            expanded = (
                all(valid.values())
                and ans["full"]["rows"] == ans["extend"]["rows"]
                and ans["full"]["native"] == ans["extend"]["native"]
                and all(v["new_get"] == 0 and v["new_ocr"] == 0 for v in ans.values())
            )
            repeat = sha(dump({p: v["rows"] for p, v in ans.items()}))
        g = gold[op["id"]]
        detail = version(
            g, record, ans, templates["both"], op, valid.get("full", False)
        )
        if op["profile"] == "E00" and op["kind"] == "mixed":
            detail["digital_part"] = version(
                g, record, ans, templates["both"], op, valid.get("full", False), True
            )
        detail.update(
            layout=manifest[op["id"]]["layout"],
            audit=all(valid.values()),
            phase_audit=valid,
            expanded=expanded,
            repeat=repeat,
            links=links,
            reopened=reopened,
            error=op["error"],
        )
        details.append(detail)
    return details
