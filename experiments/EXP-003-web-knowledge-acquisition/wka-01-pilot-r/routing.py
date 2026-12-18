"""Risk flags v1. No lookup by example, model scores, other modes or labels."""

from collections import defaultdict
import re

import source  # noqa: F401  shared parser and pinned dependency paths
from evaluate import locate, normal, scale
from review_rules import route

MONTH = (
    r"(?:январ|феврал|март|апрел|ма[еяйю]|ию[нл]|август|сентябр|октябр|ноябр|декабр)\w*"
)
YEAR = r"(?:19|20)\d{2}"
ISO = re.compile(r"\b" + YEAR + r"-\d\d-\d\d\b")
DATE = re.compile(
    r"\b(?:" + MONTH + r"|" + YEAR + r"|\d\d?\.\d\d?\." + YEAR + r")\b", re.I
)
EVENT = re.compile(
    r"\b(?:ввел|введ|внедр|запуст|запланир|заверш|начал|предлож|получи|состоя|выпуст|"
    r"постро|постав|изготов|откры|приобр|сократ|сниз|увелич|достиг|созда|реализ|прове)\w*",
    re.I,
)
EFFECT = re.compile(
    r"(?:эффект|результат|сокра[тщ]|сниз|уменьш|увелич|снижен|сэконом|вырос)", re.I
)
ACTUAL = re.compile(
    r"\b(?:сократил|снизил|увеличил|уменьшил|вырос|возрос|достиг|сэкономил|"
    r"получен|сокращен|снижен|увеличен|уменьшен|составил)(?:а|о|и|ы|ась|ось|ись|ся)?\b",
    re.I,
)
INTENT = re.compile(
    r"\b(?:планир|планов|цель|чтобы|ожида|позволит|намер|предстоит|нацел|для)\w*", re.I
)
ENTITY = re.compile(r"\b(?:пао|оао|зао|ооо|ао|ип|группа|филиал|дочерн\w+)\b", re.I)
ID = re.compile(r"\b(?:ИНН|ОГРН)\s*[:№-]?\s*(\d{10}|\d{13})\b", re.I)


def dated_event(lines):
    """Date and event predicate must share a non-heading sentence."""
    for line in lines:
        for sentence in re.split(r"[!?;\n]|(?<!\d)\.\s+", normal(line)):
            if EVENT.search(sentence) and DATE.search(sentence):
                if not re.search(r"\b(?:публикац|опубликован|размещен)\w*", sentence):
                    return True
    return False


def bound(proof, lines, positions, evidence):
    idx = positions.get(proof["block"], -1)
    q = proof["quote"]
    if (
        idx >= 0
        and q.strip()
        and q in lines[idx]
        and lines[idx].find(q, lines[idx].find(q) + 1) == -1
    ):
        if any(e["block"] == proof["block"] and q in e["quote"] for e in evidence):
            return dict(proof, block=idx)
    return {}


def identity_reasons(answer, doc, proof):
    if answer["identity"] != "explicit":
        return {"identity_payload"} if any(answer["identifier"].values()) else set()
    if not proof:
        return {"identity_evidence"}
    quote = proof["quote"]
    name = answer["mention"].strip()
    line = doc["blocks"][proof["block"]]["text"]
    target = normal(doc["subject"])
    kind = {"inn": "ИНН", "ogrn": "ОГРН"}.get(proof["kind"])
    # Co-occurrence is not enough. Require a single direct apposition.
    if (
        not kind
        or not name
        or not re.search(
            r"(?<!\w)"
            + re.escape(name)
            + r"\s*[,(:–—-]?\s*"
            + kind
            + r"\s*[:№-]?\s*"
            + re.escape(proof["value"])
            + r"\b",
            quote,
            re.I,
        )
    ):
        return {"identity_evidence"}
    if (
        normal(name) != target
        or len(ENTITY.findall(line)) > 1
        or len(ID.findall(line)) != 1
        or re.search(
            r"групп|консолидир|филиал|дочерн",
            normal(answer["scope"] + " " + doc["subject"]),
        )
    ):
        return {"identity_ambiguous"}
    return set()


def inspect_answer(req, task, answer, hits):
    reasons = set()
    blocks = req["blocks"]
    lines = [b["text"] for b in blocks]
    pos = {b["id"]: i for i, b in enumerate(blocks)}
    evidence = [
        e
        for e, h in zip(answer["evidence"], hits, strict=True)
        if h["match"] == "exact"
    ]
    if not evidence or len(evidence) != len(hits):
        reasons.add("locator")
    if (
        answer["subject"] != req["subject"]
        or not answer["mention"].strip()
        or not any(answer["mention"] in b for b in lines)
    ):
        reasons.add("subject")
    quoted = [
        e["quote"] for e in evidence if blocks[pos[e["block"]]]["kind"] != "heading"
    ]
    ident, effect = (
        bound(answer[k], lines, pos, evidence)
        for k in ("identifier", "effect_evidence")
    )
    proxy = dict(answer, identifier=ident, effect_evidence=effect)
    claim = answer["decision"] != "insufficient"
    reasons.update(route(proxy, lines, dated_event=claim and dated_event(quoted)))
    reasons.update(identity_reasons(answer, req, ident))
    question = task["requirement"]
    if (
        answer["time"]
        and answer["time_precision"] == "unknown"
        or (not answer["time"] and answer["time_precision"] != "unknown")
    ):
        reasons.add("time_precision")
    if any(b["kind"] == "cell" for b in blocks):
        if answer["mention"] != lines[0]:
            reasons.add("subject")
        if answer["unit"] != lines[2] or answer["scale"] != scale(lines[2]):
            reasons.add("scale")
        dates = set(ISO.findall(question))
        selected = {
            d
            for e in evidence
            if blocks[pos[e["block"]]]["kind"] == "header"
            for d in ISO.findall(e["quote"])
        }
        if not dates or selected != dates or answer["time"] not in dates:
            reasons.add("report_date")
    elif claim:
        if answer["relation"] == "measured_effect" or (
            EFFECT.search(question)
            and not re.search(
                r"цель|планир|работ[аыу]|для чего|направлен", question, re.I
            )
        ):
            text = normal(effect.get("quote"))
            if not (
                answer["modality"] == "actual"
                and ACTUAL.search(text)
                and not INTENT.search(text)
            ):
                reasons.add("effect")
        if answer["modality"] == "actual" and any(
            re.search(r"запланир|намерен", q, re.I) for q in quoted
        ):
            reasons.add("plan")
    return sorted(reasons)


def assess(req, answer, expected_hash):
    """Only the content of the current call and its technical checks enter here."""
    hits = locate(req, answer, expected_hash)
    flags = {}
    marks = defaultdict(set)
    for task, a in zip(req["tasks"], answer["answers"], strict=True):
        key = task["id"]
        flags[key] = inspect_answer(req, task, a, hits[key])
        if any(b["kind"] == "cell" for b in req["blocks"]):
            for field in ("mention", "scale", "unit"):
                marks[field].add(a[field])
        if a["identity"] == "explicit":
            marks["identifier"].add((a["identifier"]["kind"], a["identifier"]["value"]))
    combined = {code for reasons in flags.values() for code in reasons}
    combined.update("mixed_" + k for k, values in marks.items() if len(values) > 1)
    return dict(reasons=sorted(combined), flags=flags, locations=hits)


def restrict(answer, reasons):
    """Identity-only alternative. Keep raw fields on disk, do not invent an ID."""
    if answer["identity"] == "explicit" and any(
        x.startswith("identity_") for x in reasons
    ):
        return dict(
            answer,
            identity="unresolved",
            identifier={k: "" for k in answer["identifier"]},
        )
    return answer
