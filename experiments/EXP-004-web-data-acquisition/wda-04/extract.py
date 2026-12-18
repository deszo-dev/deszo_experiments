"""Map one public WDA-03R representation to observations. No reference imports."""

import re
from collections import Counter

from adapters import bindings, project
from common import VERSION, dump, sha
from packet import address, ids, validate

YEAR = re.compile(r"(?<!\d)(?:19|20)[0-9]{2}(?!\d)")
MARK = re.compile(r"(?:\*+|\[[0-9]+\])\s*$")
UNIT = re.compile(
    r"(?<!\w)(?:(?:тыс|млн|млрд|трлн)\.?\s*)?(?:шт\.?|ед\.?|кг|тонн\w*)(?!\w)", re.I
)


def folded(s):
    return " ".join(s.casefold().split())


def in_set(s, values):
    return folded(s) in {folded(name) for name in values}


def metric_name(text, names):
    hits = {
        name.casefold()
        for name in names
        if re.search(r"(?<!\w)" + re.escape(name) + r"(?!\w)", text, re.I)
    }
    return sorted(hits)


def value_of(b):
    """Strip only a terminal, linked footnote marker, preserving its raw evidence."""
    s = b["text"]
    return MARK.sub("", s).rstrip() if b.get("notes") else s


def integer(s):
    s = s.strip()
    if s == "":
        return None, "empty", "empty"
    if s in ("-", "–", "—", "−"):
        return None, "absent", "dash"
    if s.casefold() in ("н/д", "н.д.", "нет данных"):
        return None, "absent", "not_available"
    if re.fullmatch(r"[0-9]+\s*[-–—]\s*[0-9]+", s):
        return None, "ambiguous", "range"
    if (
        not re.fullmatch(r"(?:[0-9]+|[0-9]{1,3}(?:[ \u00a0\u202f][0-9]{3})+)", s)
        or len(s) > 32
    ):
        return None, "unreadable", "unreadable"
    return int("".join(s.split())), "value", None


def cite(rec, b, role):
    loc = {"path": b["path"]} if "path" in b else {"page": b["page"], "box": b["box"]}
    return dict(
        **ids(rec),
        role=role,
        block_id=b["id"],
        pos=b["pos"],
        range=b["range"],
        quote=b["text"],
        **loc,
    )


def items(row, template):
    by_id = {b["id"]: b for b in row["blocks"]}
    cells = [b for b in row["blocks"] if b["kind"] == "cell"]
    headers = {b["id"]: [by_id[i] for i in b["headers"]] for b in cells}

    def column(labels):
        return [
            b for b in cells if any(in_set(h["text"], labels) for h in headers[b["id"]])
        ]

    models = column(template["model_headers"])
    units = column(template["unit_headers"])
    years = column(template["year_headers"])
    excluded = {b["id"] for b in models + units + years}
    for cell in cells:
        if cell["id"] in excluded:
            continue
        head = headers[cell["id"]]
        label = " / ".join(b["text"] for b in head)
        metrics = metric_name(label, template["metrics"])
        y = [(b, x.group()) for b in head + years for x in YEAR.finditer(b["text"])]
        if not metrics and head and not YEAR.search(label) and not UNIT.search(label):
            continue
        distinct = {int(raw) for b, raw in y}
        if distinct and not distinct.intersection(template["years"]):
            continue
        u = [(b, x.group()) for b in head + units for x in UNIT.finditer(b["text"])]
        yield dict(
            cell=cell,
            headers=head,
            models=models,
            years=y,
            units=u,
            metrics=metrics,
            label=label,
            key=(tuple(metrics), tuple(sorted(distinct))),
        )


def emit(record, row, template, profile, item, ambiguous, bound):
    cell = item["cell"]
    models = item["models"]
    headers = item["headers"]
    years = item["years"]
    units = item["units"]
    level = row["level"]
    metric = item["label"]
    links = [cell, *models, *[b for b, _ in years + units if b["kind"] == "cell"]]
    by_id = {b["id"]: b for b in row["blocks"]}
    notes = [by_id[i] for i in dict.fromkeys(k for b in links for k in b["notes"])]
    references = {}
    for role, blocks in (
        ("model", models),
        ("metric_raw", headers),
        ("year", [b for b, _ in years]),
        ("unit", [b for b, _ in units]),
        ("notes", notes),
    ):
        references[role] = [cite(record, b, role) for b in blocks]
    references["quantity"] = [cite(record, cell, "quantity")] + [
        ev for group in references.values() for ev in group
    ]
    fields = {}

    def field(k, raw, value, rule, status="value", reason=None, evidence=None):
        fields[k] = dict(
            raw=raw,
            value=value,
            rule=rule,
            status=status,
            reason=reason,
            level=level,
            evidence=references[k] if evidence is None else evidence,
        )

    if len(models) == 1 and value_of(models[0]).strip():
        field("model", models[0]["text"], value_of(models[0]), "literal-linked-marker")
    else:
        field(
            "model",
            None,
            None,
            "literal-linked-marker",
            "ambiguous" if len(models) > 1 else "absent",
            "missing_model",
        )
    if not item["metrics"]:
        field(
            "metric_raw",
            metric or None,
            None,
            "header-chain",
            "incomplete",
            "missing_header" if not metric or YEAR.search(metric) else "other_metric",
        )
    elif len(item["metrics"]) > 1:
        field(
            "metric_raw", metric, None, "header-chain", "ambiguous", "ambiguous_context"
        )
    else:
        field("metric_raw", metric, metric, "header-chain")
    val, status, reason = integer(value_of(cell))
    field("quantity", cell["text"], val, template["quantity_rule"], status, reason)
    if not years:
        field("year", None, None, "year-token", "absent", "missing_year")
    elif ambiguous or len(years) != 1:
        field(
            "year",
            [s for _, s in years],
            None,
            "year-token",
            "ambiguous",
            "ambiguous_year",
        )
    else:
        field("year", years[0][1], int(years[0][1]), "year-token")
    labels = {folded(s): v for s, v in template["units"].items()}
    if not units:
        field("unit", None, None, "dictionary", "absent", "missing_unit")
    elif len(units) != 1:
        field(
            "unit",
            [s for _, s in units],
            None,
            "dictionary",
            "ambiguous",
            "ambiguous_context",
        )
    elif folded(units[0][1]) not in labels or unknown_scale(units[0], template):
        field("unit", units[0][1], None, "dictionary", "unreadable", "unknown_unit")
    else:
        field("unit", units[0][1], labels[folded(units[0][1])], "dictionary")
    if "notes" not in template["required_fields"]:
        field("notes", None, None, "linked-notes", "not_requested", "not_requested", [])
    elif any(b.get("note_error") for b in links):
        field("notes", None, None, "linked-notes", "incomplete", "missing_note")
    elif notes:
        raw = [b["text"] for b in notes]
        field("notes", raw, raw, "linked-notes")
    else:
        field("notes", [], [], "linked-notes", "absent", "no_note")
    reason = next(
        (
            f["reason"]
            for f in fields.values()
            if f["reason"] not in (None, "no_note", "not_requested")
        ),
        None,
    )
    if bound is not None and any(
        v["block_id"] not in bound for v in references["quantity"]
    ):
        reason = "selector_mismatch"
        fields["quantity"].update(value=None, reason=reason, status="error")
    if not reason and row["incomplete"]:
        reason = "incomplete_context"
    decision = (
        "abstain"
        if reason
        else ("automatic" if level == "source_verified" else "candidate")
    )
    return dict(
        contract=VERSION,
        profile=profile,
        **ids(record),
        position=cell["pos"],
        address=row["address"],
        level=level,
        fields=fields,
        decision=decision,
        reason=reason,
    )


def unknown_scale(ref, template):
    b, token = ref
    prefix = b["text"].partition(token)[0]
    for value in template["metrics"]:
        prefix = re.sub(
            r"(?<!\w)" + re.escape(value) + r"(?!\w)", " ", prefix, flags=re.I
        )
    prefix = YEAR.sub(" ", prefix)
    words = re.findall(r"\w+", prefix.casefold())
    return any(
        w not in ("на", "за", "в", "г", "год", "ед", "изм", "единица") for w in words
    )


def compute(packet, profile, template, cache=None):
    validate(packet)
    rec = packet["record"]
    binding = sha(
        dump([address(rec), profile, rec["original"]["sha256"], packet["rows"]])
    )
    reuse = cache is not None and cache["binding"] == binding
    native = cache["native"] if reuse else project(packet, profile)
    bound = bindings(native, rec)
    rows = []
    for row in packet["rows"]:
        candidates = list(items(row, template))
        counts = Counter(c["key"] for c in candidates)
        for c in candidates:
            cell = c["cell"]
            if profile == "E03" and rec["pages"][cell["page"] - 1]["ocr"]:
                continue
            rows.append(
                emit(rec, row, template, profile, c, counts[c["key"]] > 1, bound)
            )
    return dict(
        rows=rows,
        binding=binding,
        native=native,
        reused_selector=bool(profile != "E00" and reuse),
        source_passes=int(not reuse and profile != "E00"),
        processed_fields=6 * len(rows),
        new_get=0,
        new_ocr=0,
    )
