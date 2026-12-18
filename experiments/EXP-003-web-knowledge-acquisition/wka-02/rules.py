"""WKA-02 routing 1.0.0. No reference, family or extraction-mode input."""

from decimal import Decimal
from datetime import date
import re
from contract import addresses, proof
from evaluate import normal, number, scale

U, S, N, X = "UNRESOLVED", "SATISFIED", "EXPLICIT_NEGATIVE", "CONFLICT"
CLOSED = {S, N}


def result(p, decision, reason, coverage=U, *, conflict=None, tech=False):
    if conflict:
        coverage = X
    gap = None
    if coverage not in CLOSED:
        field = (
            "conflict"
            if conflict
            else (
                reason
                if decision != "accept"
                else (
                    "identity"
                    if p["candidate"]["identity"] == "unresolved"
                    else "coverage"
                )
            )
        )
        gap = dict(
            field=field,
            scope=p["version"],
            reason=reason,
            checked=p["checked"],
            action=(
                "reconcile_versions"
                if conflict
                else "verify_entity" if field == "identity" else "review_evidence"
            ),
        )
    return dict(
        decision=decision,
        closure=coverage,
        reason=reason,
        gap=gap,
        technical=tech,
        versions=[p["version"]] + ([conflict["version"]] if conflict else []),
    )


def possible(p):
    """V0 copies the extractor's asserted identity, polarity and date."""
    a = p["candidate"]
    if a["identity"] == "explicit" and a["time"].strip():
        if a["decision"] == "supported" and a["polarity"] == "positive":
            return S
        if (
            p["kind"] == "yes_no"
            and a["decision"] == "refuted"
            and a["polarity"] == "negative"
        ):
            return N
    return U


def baseline(p, conflict=None):
    return result(p, "accept", "as_submitted", possible(p), conflict=conflict)


def linked(p):
    """This release has no reliable entity registry except the fictitious literal grammar."""
    a = p["candidate"]
    if a["subject"] != p["subject"] or a["mention"] != p["subject"]:
        return False
    k = p["evidence_id"]
    if not re.fullmatch("[A-Z]-[0-9]{3}", k):
        return False
    expected = f"{p['subject']}, учебный реестр {k}."
    return any(
        expected in e["quote"].split(". ")[0] + "." and e["quote"].startswith(expected)
        for e in a["evidence"]
    )


def quantity(s):
    n = number(s)
    return Decimal(n) if n is not None else None


def currency(unit):
    return normal(re.sub(r"^(?:млрд|млн|тыс)\.?\s+", "", normal(unit)))


def table(p):
    a = p["candidate"]
    b = p["blocks"]
    data = [i["text"] for i in b]
    fmt = ("heading heading unit header header " + "row cell cell " * 3).split()
    if [i["kind"] for i in b] != fmt:
        return "open", "table_shape"
    m = re.fullmatch(
        r"Какова общая сумма (активов|обязательств|капитала) группы на "
        r"(\d{4}-\d{2}-\d{2}) в представленной редакции\?",
        p["requirement"],
    )
    if not m or " · " not in data[1]:
        return "open", "question"
    concept, when = m.groups()
    headers = [d[:10] for d in data[3:5]]
    try:
        if any(date.fromisoformat(d) > date.fromisoformat(p["as_of"]) for d in headers):
            return "reject", "after_cut"
    except ValueError:
        return "open", "date_format"
    if len(set(headers)) < 2 or when not in headers:
        return "open", "columns"
    col = headers.index(when)
    row = {"активов": 5, "обязательств": 8, "капитала": 11}[concept]
    for i, label in [(5, "актив"), (8, "обязательств"), (11, "капитал")]:
        if label not in normal(data[i]):
            return "open", "row_label"
    for j in (0, 1):
        x, y, z = [quantity(data[i + j]) for i in (6, 9, 12)]
        if None in (x, y, z) or x != y + z:
            return "open", "unbalanced"
    cell = row + 1 + col
    required = {(b[i]["id"], data[i]) for i in (0, 1, 2, 3 + col, row, cell)}
    quotes = {(e["block"], e["quote"]) for e in a["evidence"]}
    if not required <= quotes:
        return "open", "table_context"
    if a["mention"] != data[0] or p["subject"] != "Группа " + data[0]:
        return "reject", "mention"
    if (
        a["decision"] != "supported"
        or a["modality"] != "actual"
        or a["polarity"] != "positive"
    ):
        return "reject", "decision"
    if normal(a["role"]) != normal("группа по консолидированной отчётности"):
        return "reject", "role"
    if normal(a["relation"]) != "итог " + concept:
        return "reject", "relation"
    if a["time"] != when:
        return "reject", "date"
    wanted = data[1].split(" · ", 1)[1] + data[3 + col][10:]
    if normal(a["scope"]) != normal(wanted):
        return "reject", "scope"
    if not currency(data[2]) or currency(data[2]) != currency(a["unit"]):
        return "reject", "unit"
    if a["scale"] != scale(a["unit"]):
        return "reject", "scale"
    value = quantity(a["value"])
    if value is None or value * Decimal(a["scale"]) != quantity(data[cell]) * Decimal(
        scale(data[2])
    ):
        return "reject", "amount"
    if a["conflict"] or a["limits"]:
        return "open", "qualifier"
    return "accept", "table_match"


def program(p, conflict=None):
    a = p["candidate"]
    hard = addresses(p)

    def out(d, r):
        return result(p, d, r, conflict=conflict)

    if hard:
        return out("reject", hard)
    if (
        a["subject"] != p["subject"]
        or not a["mention"].strip()
        or all(a["mention"] not in b["text"] for b in p["blocks"])
    ):
        return out("reject", "subject")
    if a["identity"] == "explicit" and not linked(p):
        return out("reject", "identity")
    if not a["reason"].strip():
        return out("reject", "reason")
    if a["decision"] == "insufficient":
        if not a["gap"].strip() or a["value"] or a["polarity"] != "unknown":
            return out("reject", "gap")
        if set(p["checked"]) != {b["id"] for b in p["blocks"]}:
            return (
                out("reject", "search")
                if p["checked"]
                else out("open", "unknown_search")
            )
        if "ИНН" in p["requirement"] and "ИНН" not in a["gap"]:
            return out("reject", "missing_field")
        return out("open", "absence")
    if any(b["kind"] == "cell" for b in p["blocks"]):
        return out(*table(p))
    if conflict:
        return out("open", "conflict")
    if a["decision"] == "refuted":
        return out("open", "refutation")
    text = " ".join(e["quote"] for e in a["evidence"])
    if not a["time"].strip() and re.search(r"\b(?:19|20)\d\d\b", text):
        return out("open", "event_time")
    if re.search(r"\bдо\s+\d", text) and "до " not in a["value"].lower():
        return out("open", "limit")
    return out("open", "semantics")


def ai(p, r, conflict=None):
    if r is None:
        return result(p, "missing", "not_measured", conflict=conflict, tech=True)
    if addresses(p):
        return result(p, "reject", "invalid_locator", conflict=conflict)
    if not proof(p, r) or (r["decision"] == "reject" and not r["field"].strip()):
        return result(p, "open", "check_evidence", conflict=conflict)
    if r["closure"] not in CLOSED and not (r["gap"].strip() and r["next"].strip()):
        return result(p, "open", "check_gap", conflict=conflict)
    d = r["decision"]
    c = (
        r["closure"]
        if d == "accept" and linked(p) and possible(p) == r["closure"]
        else U
    )
    return result(p, d, "ai_" + d, c, conflict=conflict)


def route(v1):
    return v1["decision"] == "open" and v1["closure"] != X


def hybrid(p, v1, v2):
    if not route(v1):
        return v1
    if v2["technical"]:
        return result(p, "open", "ai_unavailable", tech=True)
    return v2


def expected(row, independent):
    """Locked rule for unresolved conflicts with a separate blind assessor."""
    if not row.get("judge"):
        return row["truth"]
    if (
        independent is None
        or not proof(row["packet"], independent)
        or independent["decision"] != row["pilot"]
        or independent["closure"] != U
    ):
        return "disputed"
    return independent["decision"]
