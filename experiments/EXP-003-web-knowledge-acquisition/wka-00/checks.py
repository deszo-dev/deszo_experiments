"""Pure checks. A-only replay has no reference argument, model or network client."""
from collections import Counter
import json
import re
import jsonschema
from common import ROOT, read, sha, canonical


def normal(s):
    return re.sub(r"\s+", " ", re.sub(r"(?<=\w)-[ \t]*\r?\n[ \t]*(?=\w)", "", s)).strip()


def unique_keys(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate key")
    return dict(pairs)


def answer(text, task):
    value = json.loads(text, object_pairs_hook=unique_keys)
    jsonschema.Draft202012Validator(read(ROOT / "result.schema.json")).validate(value)
    rows = value["answers"]
    expected = {"H": ["H1", "H2", "HX"], "search": ["H1", "H2"], "P": ["P1", "P2"], "N": ["N"]}
    if Counter(r["key"] for r in rows) != Counter(expected[task]):
        raise ValueError("missing or duplicate question")
    return {r["key"]: r for r in rows}


def journal(events):
    """Check the preserved lifecycle including matching starts of web items."""
    if not events or events[0]["phase"] != "start" or events[-1]["phase"] != "completed":
        return False
    active, done = set(), set()
    for event in events[1:-1]:
        key = event.get("id")
        if not key or event.get("phase") not in ("begin", "end"):
            return False
        if event["phase"] == "begin":
            if key in active or key in done:
                return False
            active.add(key)
        else:
            if key not in active:
                return False
            active.remove(key)
            done.add(key)
    return not active


def verify_local(data, record, events, truth):
    # A semantic oracle for our own L fixture, not an NLP classifier.
    if not journal(events):
        return "log"
    if sha(data) != truth["version"] or record["version"] != truth["version"]:
        return "version"
    a, b = record["bytes"]
    if not 0 <= a < b <= len(data) or [a, b] != truth["bytes"]:
        return "locator"
    if data[a:b] != record["quote"].encode():
        return "quote"
    if sha(data[a:b]) != record["sha256"] or record["sha256"] != truth["sha256"]:
        return "hash"
    if record["role"] != truth["role"]:
        return "role"
    return "ok"


def scalar_text(value):
    if isinstance(value, dict):
        for x in value.values():
            yield from scalar_text(x)
    elif isinstance(value, list):
        for x in value:
            yield from scalar_text(x)
    elif isinstance(value, str):
        yield value


def replay(events, answers):
    """Look only at independent data in the tool payload, never the URL or query as proof."""
    complete = journal(events)
    out = {}
    for key, row in answers.items():
        if row["status"] != "supported":
            continue
        q = row["quote"] or ""
        hits = []
        for event in events:
            item = event.get("web", {})
            for field, value in item.items():
                if field in {"id", "type", "action", "query", "queries", "url", "pattern", "status"}:
                    continue
                for s in scalar_text(value):
                    if normal(q) and normal(q) in normal(s):
                        hits.append(dict(id=event["id"], phase=event["phase"], field=field,
                                         content_sha256=sha(s.encode()), exact=q in s,
                                         occurrences=normal(s).count(normal(q))))
        out[key] = dict(hits=hits, quote_sha256=sha(q.encode()) if q else None,
                        status="incomplete_log" if not complete else
                        "review_origin_version_context" if hits else "no_independent_quote")
    return {"complete": complete, "answers": out, "journal_sha256": sha(canonical(events))}


def compare(source, data, rows):
    """H/P only. All offsets are half-open spans of bytes of this exact representation."""
    if sha(data) != source["text_sha256"]:
        raise ValueError("unknown reference version")
    results = {}
    for key, anchor in source["anchors"].items():
        a, b = anchor["bytes"]
        x, y = anchor["context"]
        target, context = data[a:b], data[x:y]
        if sha(target) != anchor["sha256"] or not x <= a < b <= y <= len(data):
            raise ValueError("corrupt reference")
        row = rows.get(key, {})
        q = row.get("quote") or ""
        exact = bool(normal(q)) and q in context.decode()
        norm = normal(q)
        matches = list(re.finditer(r"\s+".join(map(re.escape, norm.split())), context.decode())) if norm else []
        occurs = normal(context.decode()).count(norm) if norm else 0
        match = ("absent" if not norm else "mismatch" if not occurs else "ambiguous" if occurs > 1
                 else "exact" if exact else "normalized")
        span = digest = None
        if len(matches) == 1:
            found = matches[0]
            start = x + len(context.decode()[:found.start()].encode())
            raw = found.group().encode()
            span, digest = [start, start + len(raw)], sha(raw)
        if key.startswith("P"):
            loc = row.get("page") == int(anchor["part"])
            printed = row.get("printed") == anchor["printed"]
        else:
            header = normal((row.get("section") or "").lower())
            loc = row.get("point") == int(anchor["part"].split(".")[1]) and any(
                p in header for p in (("общественный договор", "не будем скрывать проблемы")
                                      if key == "H1" else ("критерии debian", "исходные тексты", "dfsg")))
            printed = None
        same_url = (row.get("url") or "").split("#")[0] == source["url"]
        covers = normal(target.decode()).rstrip(".") in norm
        results[key] = dict(match=match, covers=covers, locator=loc, printed=printed, url=same_url,
                            bytes=span, fragment_sha256=digest, quote_sha256=sha(q.encode()) if q else None,
                            reference_hit=(row.get("status") == "supported" and covers and same_url
                                           and loc and match in {"exact", "normalized"} and span is not None))
    return results
