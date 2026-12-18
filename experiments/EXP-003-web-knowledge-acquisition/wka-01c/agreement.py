"""Before adjudication, preserve mismatches even if subsequently resolved."""

from collections import Counter
from decimal import Decimal
import re
from common import ROOT, get, sha, check, proof, excerpt
from review import refs, norm
from metrics import check_doc
from candidates import projection

GAPS = {
    "cost": "absent",
    "role": "role",
    "supplier": "absent",
    "scope": "scope",
    "plan": "plan",
    "product": "product",
    "precision": "precision",
    "period": "period",
    "absent": "absent",
}


def first_v3(d, j):
    a = j["assertion"]
    table = d["series"] == "F"
    result = dict(
        subject=d["subject"],
        outcome=j["outcome"],
        proposed=j.get("proposed"),
        reason=None if a else GAPS[j["method"]],
        missing=j["missing"],
        refs=refs(j),
        search=None,
    )
    if table:
        date = re.search(r"\d{4}-\d{2}-\d{2}", j["requirement"])[0]
        relation = (
            "итог " + re.search("активов|капитала|обязательств", j["requirement"])[0]
        )
        result.update(
            role="group",
            relation=relation,
            time=date,
            unit=excerpt(d["doc"], 2),
            modality="actual",
            scope=a["scope"] if a else excerpt(d["doc"], 1).split("·", 1)[1].strip(),
        )
    else:
        result.update(
            role="организация публикации",
            relation=j["requirement"].rstrip("?"),
            scope="описанный в публикации случай",
            time=a["time"] if a else None,
            unit=a["unit"] if a else None,
            modality=a["modality"] if a else None,
        )
    result.update(
        value=(j.get("actual") or a["value"]) if a else None,
        polarity=a["polarity"] if a else None,
    )
    if result["reason"] == "absent":
        result.update(
            refs=[], search="Проверены все абзацы версии, поле из вопроса отсутствует"
        )
    return result


def difference_v3(a, b, table):
    errors = []
    for k in a:
        if k in ("refs", "search", "missing"):
            continue
        x, y = a[k], b[k]
        if table and k in ("value", "proposed") and x is not None and y is not None:
            equal = Decimal(str(x).replace(",", ".")) == Decimal(
                str(y).replace(",", ".")
            )
        else:
            equal = norm(x) == norm(y)
        if not equal:
            errors.append(k)
    if a["outcome"] == "insufficient" and not b["missing"]:
        errors.append("missing")
    if (
        a["refs"]
        and not set(a["refs"]) <= set(b["refs"])
        or not a["refs"]
        and (b["refs"] or not b["search"])
    ):
        errors.append("evidence")
    return errors


def difference(a, b, table=False):
    """Strict default. Only examine_v3 may replay the presence-only historical rule."""
    from review_rules import valid_scan

    required = {"outcome", "refs", "reason", "missing", "search"}
    if not required <= a.keys() or a.keys() != b.keys():
        return ["schema"]
    errors = []
    for k in a:
        if k in ("refs", "search", "missing"):
            continue
        x, y = a[k], b[k]
        if table and k in ("value", "proposed") and x is not None and y is not None:
            equal = Decimal(str(x).replace(",", ".")) == Decimal(str(y).replace(",", "."))
        elif k == "value":
            equal = norm(x) == norm(y)
        else:
            equal = x == y
        if not equal:
            errors.append(k)
    if a["outcome"] == "insufficient":
        if not a["missing"] or a["missing"] != b["missing"]:
            errors.append("missing")
        if not a["reason"] and "reason" not in errors:
            errors.append("reason")
        if a["search"] != b["search"] or not valid_scan(a) or not valid_scan(b):
            errors.append("search")
        if not a.get("version") or not a.get("representation"):
            errors.append("unbound")
    if not set(a["refs"]) <= set(b["refs"]) or not a["refs"] and (b["refs"] or not b["search"]):
        errors.append("evidence")
    return errors


def examine_v3(source, docs):
    lock = get(ROOT / "review-lock.json")["proofs"][source]
    folder = ROOT / "blind" / source
    for name, key in [
        ("second.json", "second"),
        ("method.txt", "method"),
        ("read.json", "blind"),
    ]:
        check(sha((folder / name).read_bytes()) == lock[key], "blind seal")
    check(
        lock["first"] == sha((ROOT / (source + "-first.json")).read_bytes()),
        "first seal",
    )
    check(projection(docs) == get(folder / "read.json"), "blind projection")
    # Only the separate dev projection is parsed. The mixed original is hashed.
    stage = ROOT / (source + "-second-dev.json")
    gate = get(ROOT / "gate.json")
    check(sha(stage.read_bytes()) == gate["files"][stage.name], "dev answer copy")
    second = get(stage)
    rows = {}
    for di, (d, answers) in enumerate(zip(docs, second, strict=True)):
        if d["split"] != "dev":
            check(answers is None, "holdout must stay sealed")
            continue
        check_doc(d)
        doc = d["doc"]
        for qi, (j, b) in enumerate(zip(d["jobs"], answers, strict=True)):
            a = first_v3(d, j)
            b.setdefault("search", None)
            check(
                b.keys() == a.keys()
                and b["outcome"] in ("supported", "refuted", "insufficient"),
                "blind fields",
            )
            check(
                all(type(i) is int and 0 <= i < len(doc["blocks"]) for i in b["refs"]),
                "blind references",
            )
            errors = difference_v3(a, b, source == "F")
            if b["value"] is not None:
                val = (
                    str(b["value"]).replace(".", ",")
                    if source == "F"
                    else str(b["value"])
                )
                if not any(val.lower() in excerpt(doc, i).lower() for i in b["refs"]):
                    errors.append("unanchored")
            if a["search"]:
                j["absence"] = dict(
                    version=doc["version_id"],
                    representation=doc["representation"]["sha256"],
                    scope="whole",
                    checked=len(doc["blocks"]),
                    field=j["requirement"],
                    reason=j["missing"],
                    search=a["search"],
                )
            rows[j["id"]] = dict(
                key=f"{source}{di}.{qi}",
                version=doc["version_id"],
                representation=doc["representation"]["id"],
                first=a,
                blind=b,
                blind_links=[proof(doc, i) for i in b["refs"]],
                errors=errors,
                split=d["split"],
                series=j["series"],
                diagnostic=d.get("diagnostic", False),
            )
    return rows


def totals(rows):
    summary = {}
    for k in ("F", "K", "I", "L"):
        for part in ("dev", "closed"):
            checks = [
                r for r in rows.values() if r["series"] == k and r["split"] == part
            ]
            e = [r["errors"] for r in checks]
            summary[k + "/" + part] = dict(
                n=len(e),
                outcome=sum("outcome" not in x for x in e),
                semantics=sum(not set(x) - {"evidence", "unanchored"} for x in e),
                complete=sum(not x for x in e),
                errors=dict(Counter(i for x in e for i in x)),
                confusion=dict(
                    Counter(
                        r["first"]["outcome"] + "/" + r["blind"]["outcome"]
                        for r in checks
                    )
                ),
            )
    return summary
