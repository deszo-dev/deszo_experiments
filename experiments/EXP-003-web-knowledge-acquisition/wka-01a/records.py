"""Build the two projections. No answers, source names or expected coordinates in requests."""

import hashlib
import json
import re
from pathlib import Path

DIR = Path(__file__).resolve().parent
BASE = DIR.parent / ".local/wka-01a"
CUT = "2026-12-16"
VERSION = "wka-01a/1.0.0"
MATCH = "same_version_required_blocks_exact_utf8_or_review"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def code(s):
    return sha(s.encode("utf-8"))[:24]


def dump(obj):
    return json.dumps(
        obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode()


def put(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as file:
        file.write(dump(obj) + b"\n")


def get(path):
    return json.loads(path.read_bytes())


def group(name):
    return re.sub("[^а-яa-z0-9]", "", name.lower().replace("ё", "е"))


def make_doc(
    origin, original, producer, chunks, role, subject, family, split, fmt, losses
):
    did = code("doc/" + origin["origin"])
    data, blocks = bytearray(), []
    for i, (kind, text, attributes) in enumerate(chunks):
        if not text.strip():
            raise ValueError("blank block")
        offset = len(data)
        data.extend(text.encode("utf8"))
        blocks.append(
            dict(id=f"b{i}", kind=kind, range=[offset, len(data)], **attributes)
        )
        data.extend(b"\n")
    representation = dict(
        id=code(producer + sha(data) + sha(dump(blocks))),
        format="text/plain",
        encoding="utf-8",
        producer=producer,
        text=data.decode(),
        sha256=sha(data),
        byte_length=len(data),
        status="partial",
        losses=losses,
    )
    doc = {
        "schema": "document-handoff/0.1.0",
        "document_id": did,
        "version_id": code(did + original["sha256"]),
        "source": origin,
        "original": original,
        "representation": representation,
        "blocks": blocks,
    }
    return dict(
        doc=doc,
        subject=subject,
        role=role,
        family=family,
        split=split,
        format=fmt,
        jobs=[],
    )


def excerpt(doc, block_id):
    block = doc["blocks"][block_id]
    x, y = block["range"]
    return doc["representation"]["text"].encode()[x:y].decode()


def proof(doc, index, focus=None):
    block = doc["blocks"][index]
    text = excerpt(doc, index)
    start, end = block["range"]
    if focus:
        hits = list(re.finditer(re.escape(focus), text, re.I))
        if len(hits) == 1:
            m = hits[0]
            start += len(text[: m.start()].encode())
            text = m[0]
            end = start + len(text.encode())
        elif not hits:
            raise ValueError("answer not found in source")
    return dict(
        block=block["id"],
        context=block["range"],
        range=[start, end],
        quote=text,
        sha256=sha(text.encode()),
    )


def add(
    item,
    question,
    blocks,
    *,
    value=None,
    unit=None,
    modality="actual",
    when=None,
    relation=None,
    focus=None,
    reason=None,
    missing=None,
    parent=None,
    challenge=None,
    scope=None,
    outcome="supported",
    number=None,
):
    doc, subject = item["doc"], item["subject"]
    job_id = code("task/" + doc["document_id"] + question)
    task = dict(
        id=job_id,
        subject_id=code(item["family"]),
        subject=subject,
        requirement=question.rstrip("?") + "?",
        as_of=CUT,
        documents=[
            dict(
                document_id=doc["document_id"],
                version_id=doc["version_id"],
                representation_id=doc["representation"]["id"],
            )
        ],
    )
    claim = None
    if outcome != "insufficient":
        claim = dict(
            subject=subject,
            role=item["role"],
            relation=relation or question,
            value=value,
            unit=unit,
            numeric=number,
            polarity="negative" if outcome == "refuted" else "positive",
            modality=modality,
            time=when,
            scope=scope or "описанный в публикации случай",
        )
    refs = [
        proof(doc, ix, focus if ix == blocks[-1] else None)
        for ix in dict.fromkeys(blocks)
    ]
    if claim and claim["numeric"] is not None and item["format"] == "A":
        claim["numeric"] = claim["numeric"].removesuffix(".0")
    gold = dict(
        id=job_id,
        outcome=outcome,
        assertion=claim,
        reason=reason,
        missing=missing,
        evidence=refs,
        checked="whole_representation",
        parent=parent,
        challenge=challenge,
        rule=MATCH,
        complete_for="requirement_only",
        category="C" if reason else item["format"],
        origin="controlled" if parent else "new",
        group=item["family"],
        split=item["split"],
    )
    item["jobs"].append((task, gold))
    return job_id
