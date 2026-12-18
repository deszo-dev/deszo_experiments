"""Version 1.0.0. A matching annotation is not an independently verified P1 link."""

import calendar
from datetime import date, timedelta
from decimal import Decimal, localcontext
import re
from unicodedata import normalize

from guard import HERE, LABELS, check, dump, read, sha, VERSION

LEX = read(HERE / "lexicon.json")
check(LEX["version"] == VERSION, "vocabulary")
DIRECTION = {
    "le": (None, True),
    "lt": (None, False),
    "ge": (True, None),
    "gt": (False, None),
    "exact": (True, True),
    "closed": (True, True),
    "left_open": (False, True),
    "right_open": (True, False),
    "open": (False, False),
}


def text(value):
    check(isinstance(value, str), "text")
    return " ".join(normalize("NFC", value).split())


def moment(raw):
    """Inclusive calendar granularity of an uncertain point, not state duration."""
    if raw == "":
        return None
    check(re.fullmatch(r"[0-9]{4}(?:-[0-9]{2}(?:-[0-9]{2})?)?", raw), "date format")
    parts = list(map(int, raw.split("-")))
    y, m, d = (parts + [1, 1])[:3]
    check(0 < y < 9999, "year")
    start = date(y, m, d)
    end = {
        "year": date(y, 12, 31),
        "month": date(y, m, calendar.monthrange(y, m)[1]),
        "day": start,
    }
    precision = ("year", "month", "day")[len(parts) - 1]
    return dict(
        start=start.isoformat(),
        until=(end[precision] + timedelta(days=1)).isoformat(),
        precision=precision,
    )


def number(raw, scale):
    s = text(raw)
    check(
        len(s) <= 80
        and re.fullmatch(r"[+-]?(?:\d+|\d{1,3}(?: \d{3})+)(?:[.,]\d+)?", s),
        "decimal",
    )
    check(scale in LEX["scales"], "scale")
    val = Decimal(s.replace(" ", "").replace(",", "."))
    with localcontext() as ctx:
        ctx.prec = 100
        y = val * Decimal(scale)
        step = Decimal(1).scaleb(val.as_tuple().exponent) * Decimal(scale)
        return format(y.normalize(), "f") if y else "0", format(step.normalize(), "f")


def unit(raw):
    name = text(raw)
    for code, synonyms in LEX["units"].items():
        if name == code or name in synonyms:
            return code
    check(name == "", "unregistered unit")
    return "scalar"


def quantity(row):
    q = row["qualifier"]
    value = text(row["value"])
    high = text(row["upper"])
    if q == "unavailable":
        check(not value and not high, "missing value")
        return None
    check(value, "empty answer")
    if q == "text":
        check(not high and row["scale"] == "1" and not row["unit"], "typed text")
        return dict(kind=q, text=value)
    check(q in DIRECTION, "qualifier")
    lo, step = number(value, row["scale"])
    u = unit(row["unit"])
    if q in ("closed", "left_open", "right_open", "open"):
        hi, high_step = number(high, row["scale"])
        check(Decimal(lo) < Decimal(hi), "empty interval")
    else:
        check(not high, "spurious upper")
        high_step = step
        if q in ("lt", "le"):
            hi, lo = lo, None
        elif q in ("gt", "ge"):
            hi = None
        else:
            hi = lo
    return dict(
        kind="quantity",
        unit=u,
        qualifier=q,
        lower=lo,
        upper=hi,
        inclusion=list(DIRECTION[q]),
        resolution=[step, high_step],
    )


def incompatible(value, proposed):
    """Only disjoint numeric sets can be refuted. All context must match first."""
    if (
        value["kind"] != "quantity"
        or proposed["kind"] != "quantity"
        or value["unit"] != proposed["unit"]
    ):
        return False

    def before(a, b):
        if a["upper"] is None or b["lower"] is None:
            return False
        x, y = Decimal(a["upper"]), Decimal(b["lower"])
        return x < y or x == y and not (a["inclusion"][1] and b["inclusion"][0])

    return before(value, proposed) or before(proposed, value)


def refutation(observed, offered):
    fields = (
        "subject",
        "scope",
        "predicate",
        "role",
        "time",
        "modality",
        "polarity",
        "condition",
        "version",
    )
    return all(
        observed.get(k) not in (None, "unknown") and observed.get(k) == offered.get(k)
        for k in fields
    ) and incompatible(observed["object"], offered["object"])


def locator(doc, i, start, end):
    check(type(i) is int and 0 <= i < len(doc["blocks"]), "invalid block")
    a, b = doc["blocks"][i]["range"]
    rep = doc["representation"]
    data = rep["text"].encode()
    check(
        sha(data) == rep["sha256"]
        and type(start) is type(end) is int
        and a <= start < end <= b,
        "range",
    )
    raw = data[start:end]
    return dict(
        version=doc["version_id"],
        representation=rep["sha256"],
        block=i,
        span=[start, end],
        quote=raw.decode(),
        sha256=sha(raw),
    )


def span(doc, i):
    return locator(doc, i, *doc["blocks"][i]["range"])


def anchored(value, body):
    raw = text(value)
    if re.fullmatch(r"[+-]?\d[\d ]*(?:[.,]\d+)?", raw):
        return bool(
            re.search(
                r"(?<![\w+\-])(?<!\d[.,])" + re.escape(raw) + r"(?!\w|[.,]\d)",
                text(body),
            )
        )
    return bool(raw and raw in text(body))


def scan(row, n):
    refs = row["refs"]
    seen = row["checked"]
    check(
        row["missing"]
        and re.fullmatch(r"[a-z][a-z0-9_]*", row["missing"])
        and row["reason"],
        "gap field",
    )
    check(
        all(type(i) is int and 0 <= i < n for i in seen)
        and len(seen) == len(set(seen)),
        "scan indices",
    )
    if row["reason"] == "absent":
        check(
            row["coverage"] == "whole"
            and row["method"] == "read_all"
            and not refs
            and sorted(seen) == list(range(n)),
            "incomplete scan",
        )
    else:
        check(
            row["coverage"] == "limited"
            and row["method"] == "read_context"
            and refs
            and set(refs) <= set(seen),
            "gap context",
        )


def financial(row, lines, q):
    check(
        len(lines) == 14
        and row["scope"] == "consolidated"
        and row["subject_kind"] == "group"
        and row["role"] == "reporter",
        "table subject",
    )
    r = {"balance_assets": 5, "balance_liabilities": 8, "balance_equity": 11}.get(
        row["relation"]
    )
    check(
        r
        and {
            "balance_assets": "актив",
            "balance_liabilities": "обязательств",
            "balance_equity": "капитал",
        }[row["relation"]]
        in q.casefold(),
        "row",
    )
    scale = (
        "1000000" if "млн" in lines[2] else "1000000000" if "млрд" in lines[2] else None
    )
    check(row["scale"] == scale and unit(row["unit"]) == "RUB", "table units")
    period = re.search(r"\d{4}-\d\d-\d\d", q)
    check(period, "table question")
    columns = [k for k in (3, 4) if lines[k].startswith(period[0])]
    if row["outcome"] == "insufficient":
        check(
            not columns
            and row["reason"] == "period"
            and {0, 1, 2, 3, 4, r} <= set(row["refs"]),
            "table gap",
        )
    else:
        check(len(columns) == 1 and row["observed_at"] == period[0], "column period")
        k = columns[0]
        i = r + k - 2
        check(
            {0, 1, 2, k, r, i} <= set(row["refs"])
            and row["focus"] == i
            and row["qualifier"] == "exact"
            and number(lines[i], scale) == number(row["value"], scale),
            "table proof",
        )
        if row["proposed"]:
            check(
                (number(row["proposed"], scale)[0] == number(lines[i], scale)[0])
                == (row["outcome"] == "supported"),
                "table proposal",
            )


def local_subject(doc, row):
    # Even a syntactically valid ID never promotes a mention without separate review.
    mention = text(row["mention"])
    check(mention and mention in text(doc["representation"]["text"]), "mention")
    proof = None
    if row["namespace"] or row["identifier"] or row["identity_block"] != -1:
        code = row["namespace"]
        check(row["subject_kind"] == "entity" and code in ("inn", "ogrn"), "ID type")
        proof = span(doc, row["identity_block"])
        check(
            re.fullmatch(r"\d{10}" if code == "inn" else r"\d{13}", row["identifier"])
            and row["identifier"] in re.findall(r"\b\d+\b", proof["quote"])
            and mention in proof["quote"],
            "ID evidence",
        )
    return (
        dict(version=doc["version_id"], kind=row["subject_kind"], mention=mention),
        proof,
    )


def canonical(doc, row, q):
    refs = row["refs"]
    n = len(doc["blocks"])
    check(
        row["outcome"] in LABELS
        and len(set(refs)) == len(refs)
        and all(type(i) is int and 0 <= i < n for i in refs),
        "references",
    )
    lines = [span(doc, i)["quote"] for i in range(n)]
    subject, link = local_subject(doc, row)
    check(
        row["role"] in LEX["roles"][row["relation"]]
        and row["relation"] != "unknown"
        and row["scope"] != "unknown",
        "role or relation",
    )
    if row["relation"] == "measured_effect":
        check(
            row["modality"] == "actual" and row["outcome"] != "insufficient",
            "unmeasured effect",
        )
    if row["relation"] == "target_effect":
        check(row["modality"] in ("plan", "conditional"), "intent")
    value = quantity(row)
    a, b, c = (moment(row[k]) for k in ("event_at", "event_end", "observed_at"))
    check(not b or a and a["start"] <= b["start"], "period")
    if any(x["kind"] == "cell" for x in doc["blocks"]):
        financial(row, lines, q)
    if row["outcome"] == "insufficient":
        check(value is None and row["focus"] == -1, "gap")
        scan(row, n)
    else:
        check(
            not any(
                row[k] for k in ("missing", "reason", "method", "coverage", "checked")
            ),
            "spurious scan",
        )
        check(
            value and 0 in refs and row["focus"] in refs and row["focus"] != 0,
            "proof path",
        )
        check(
            row["modality"] != "unknown" and row["polarity"] != "unknown",
            "missing modality",
        )
        check(anchored(row["value"], lines[row["focus"]]), "unanchored")
        if row["upper"]:
            check(
                any(anchored(row["upper"], lines[i]) for i in refs), "unanchored bound"
            )
        if row["outcome"] == "refuted":
            check(row["proposed"] and anchored(row["proposed"], q), "proposal")
            # A textual contradiction needs adjudication. Never infer it from inequality.
            check(
                value["kind"] == "quantity"
                and incompatible(
                    value,
                    quantity(
                        dict(row, qualifier="exact", upper="", value=row["proposed"])
                    ),
                ),
                "requires refutation review",
            )
            if not any(x["kind"] == "cell" for x in doc["blocks"]):
                raise ValueError("requires context review")
    key = dict(
        schema=VERSION,
        access="restricted-dev",
        subject=subject,
        scope=row["scope"],
        predicate=row["relation"],
        predicate_version=1,
        role=row["role"],
        object=value,
        condition=text(row["condition"]),
        modality=row["modality"],
        polarity=row["polarity"],
        event=[a, b],
        observed=c,
    )
    return dict(
        local_key=sha(b"wka-local-v4\0" + dump(key)) if value else None,
        semantic=key,
        identity_candidate=link,
        namespace=row["namespace"],
        identifier=row["identifier"],
        version=doc["version_id"],
        representation=doc["representation"]["sha256"],
        question=q,
        outcome=row["outcome"],
        proposed=text(row["proposed"]),
        missing=row["missing"],
        reason=row["reason"],
        method=row["method"],
        coverage=row["coverage"],
        checked=sorted(row["checked"]),
        evidence=[span(doc, i) for i in sorted(refs)],
    )
