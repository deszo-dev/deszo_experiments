"""Offline scoring only. locate() never receives an anchor, label or answer key."""

from decimal import Decimal, InvalidOperation
import re
from unicodedata import normalize
from common import check, sha, dump

FIELDS = "subject role relation value unit scale scope polarity modality time".split()


def normal(text):
    return " ".join(
        normalize("NFC", text or "").casefold().replace("ё", "е").split()
    ).strip(' «»".')


def number(text):
    v = "".join(text.split()).replace(",", ".")
    if not re.fullmatch(r"-?\d+(\.\d+)?", v):
        return None
    try:
        return format(Decimal(v).normalize(), "f")
    except InvalidOperation:
        return None


def scale(unit):
    for label, factor in [("млрд", "1000000000"), ("млн", "1000000"), ("тыс", "1000")]:
        if label in normal(unit):
            return factor
    return "1" if unit else ""


def representation(req):
    return b"".join(b["text"].encode() + b"\n" for b in req["blocks"])


def check_range(data, start, end, quote):
    check(0 <= start < end <= len(data), "bounds")
    check(data[start:end].decode() == quote, "UTF-8 roundtrip")
    return sha(data[start:end])


def locate(req, response, expected_hash):
    data = representation(req)
    check(
        req["version"] == response["version"] and sha(data) == expected_hash, "version"
    )
    cursor = 0
    blocks = {}
    for i, b in enumerate(req["blocks"]):
        raw = b["text"].encode()
        blocks[b["id"]] = (i, cursor, raw)
        cursor += len(raw) + 1
    out = {}
    for a in response["answers"]:
        hits = []
        for e in a["evidence"]:
            q = e["quote"].encode()
            if e["block"] not in blocks:
                hits.append(dict(match="unknown"))
                continue
            idx, pos, text = blocks[e["block"]]
            lo = text.find(q)
            if not q.strip() or lo < 0:
                hits.append(dict(match="absent", block=idx))
            elif text.find(q, lo + 1) >= 0:
                hits.append(dict(match="ambiguous", block=idx))
            else:
                hi = lo + len(q)
                digest = check_range(data, pos + lo, pos + hi, e["quote"])
                hits.append(
                    dict(
                        match="exact",
                        block=idx,
                        local=[lo, hi],
                        source=[pos + lo, pos + hi],
                        sha=digest,
                    )
                )
        out[a["id"]] = hits
    return out


def covers(hits, refs):
    return all(
        any(
            h.get("block") == int(p["block"][1:])
            and h.get("match") == "exact"
            and h["source"][0] <= p["range"][0]
            and p["range"][1] <= h["source"][1]
            for h in hits
        )
        for p in refs
    )


def compare(a, gold, hits, req):
    """Mechanical baseline prior to the documented semantic review."""
    errors = []

    def test(name, cond):
        if not cond:
            errors.append(name)

    f = gold["series"] == "F"
    truth = gold["assertion"]
    decision = gold["outcome"]
    test("decision", decision == a["decision"])
    test(
        "subject",
        normal(a["subject"]) == normal(req["subject"])
        and a["identity"] == "unresolved"
        and bool(a["mention"].strip())
        and any(a["mention"] in b["text"] for b in req["blocks"])
        and (not f or a["mention"] == req["blocks"][0]["text"]),
    )
    test("reason", bool(a["reason"].strip()))
    if decision == "insufficient":
        test(
            "gap",
            bool(a["gap"].strip()) and not a["value"] and a["polarity"] == "unknown",
        )
    elif truth:
        for k in ("role", "relation", "unit", "scope", "polarity", "modality", "time"):
            test(k, normal(a[k]) == normal(truth[k]))
        if f:
            test("scale", a["scale"] == scale(truth["unit"]))
            test(
                "value",
                number(a["value"]) is not None
                and number(a["value"]) == number(truth["value"]),
            )
        else:
            test("value", normal(a["value"]) == normal(truth["value"]))
            if a["unit"]:
                test("scale", a["scale"] == scale(a["unit"]))
        if decision == "refuted":
            test("conflict", bool(a["conflict"].strip()))
    test("quote", bool(hits) and all(h["match"] == "exact" for h in hits))
    test("coordinates", all(h["match"] not in ("unknown", "ambiguous") for h in hits))
    test("context", covers(hits, gold["evidence"]))
    return errors


PROOF = {"context", "quote", "coordinates"}
ALLOWED = set(FIELDS) | PROOF | {"reason", "decision", "gap", "conflict"}


def adjudicate(raw, decision, a, hits, gold):
    if decision is None:
        return raw
    check(
        decision["reason"].strip()
        and decision["raw"] == raw
        and decision["answer"] == sha(dump(a)),
        "review binding",
    )
    errors = decision["errors"]
    check(len(errors) == len(set(errors)) and set(errors) <= ALLOWED, "unknown error")
    check(
        set(raw) & {"decision", "quote", "coordinates"} <= set(errors),
        "cannot repair missing text",
    )
    if "context" in raw and "context" not in errors:
        indices = decision["alternative"]
        check(
            bool(indices)
            and all(
                0 <= i < len(hits) and hits[i]["match"] == "exact" for i in indices
            ),
            "missing alternative evidence",
        )
    if a["decision"] != gold["outcome"]:
        check("decision" in errors, "label mismatch")
    return errors


def candidate(a, series):
    key = {k: normal(a[k]) for k in FIELDS}
    if series == "F" and number(a["value"]) is not None:
        key["value"] = number(a["value"])
    return sha(dump(key))


def outcome(a, gold, errors):
    # One direct slot per requirement. The reference is the canonical identity,
    # only after independently checking ALL semantic fields of the prediction.
    direct = gold["kind"] == "direct"
    truth = sha(dump(gold["assertion"])) if direct else None
    semantic = a is not None and not set(errors) - PROOF
    proved = semantic and not errors
    found = None
    if a is not None and a["decision"] == "supported":
        found = truth if direct and semantic else candidate(a, gold["series"])
    return dict(
        expected=gold["outcome"],
        prediction=a["decision"] if a else "technical",
        truth=truth,
        found=found,
        semantic=semantic,
        proved=proved,
        errors=errors,
    )
