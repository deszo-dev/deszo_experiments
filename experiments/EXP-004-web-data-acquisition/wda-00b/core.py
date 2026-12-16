"""Deterministic inputs and selectors. Importing this module needs no profile or CLI."""

import hashlib
import json
import re
import sys
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parent
A = ROOT.parent / "wda-00a"
LOCAL = ROOT / ".local"
REPORT = ROOT.parent / "reports"
sys.path.insert(0, str(A))
from lab import clean, safe_url, within

sys.path.pop(0)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def read(p):
    return p.read_text(encoding="utf-8-sig")


def js(p):
    return json.loads(read(p))


def rows(p):
    return [json.loads(x) for x in read(p).splitlines() if x.strip()]


def dump(x):
    return json.dumps(x, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha(x):
    if not isinstance(x, (str, bytes)):
        x = dump(x)
    return hashlib.sha256(x if isinstance(x, bytes) else x.encode()).hexdigest()


def write(p, x, exclusive=False):
    p.parent.mkdir(exist_ok=True, parents=True)
    with p.open("xb" if exclusive else "wb") as f:
        f.write((x if isinstance(x, str) else dump(x) + "\n").encode())


def jsonl(x):
    return "".join(dump(r) + "\n" for r in x)


def require(test, reason):
    if not test:
        raise ValueError(reason)


CFG = js(ROOT / "config.json")
CASES = {t["id"]: t for t in rows(ROOT / "cases.jsonl")}
PROMPT = js(ROOT / "prompts.json")
SCHEMA = js(ROOT / "choice.schema.json")
K = CFG["slots"]
RULES = ["U1", "U2", "U3", "U4", "U5", "U6"]
DEPTH = {"main": CFG["short"], "full": CFG["long"]}
INPUTS = [
    ".gitattributes",
    ".gitignore",
    "PROTOCOL.md",
    "cases.jsonl",
    "oracle.json",
    "config.json",
    "prompts.json",
    "choice.schema.json",
    "core.py",
    "history.py",
    "runner.py",
    "test_core.py",
]
DEPENDENCIES = [
    A / "lab.py",
    A / "collect.py",
    A / "fetch.py",
    A / "receipts.jsonl",
    A / "late-links.jsonl",
    A / "cases.jsonl",
    A / "PROTOCOL.md",
    REPORT / "WDA-00A.csv",
    REPORT / "WDA-00B-plan.md",
    ROOT.parents[1] / "EXP-003-web-knowledge-acquisition/wka-00/client.py",
]


def freeze():
    return {
        p.relative_to(ROOT.parents[1]).as_posix(): sha(read(p))
        for p in sorted([ROOT / n for n in INPUTS] + DEPENDENCIES, key=lambda p: p.as_posix())
    }


def check_freeze():
    require(js(ROOT / "inputs.json") == freeze(), "inputs changed")


def query(c):
    return PROMPT["search"] + "\n" + CASES[c]["query"]


def valid_url(url, case):
    u = clean(url)
    if not u or len(u) > 600 or not safe_url(u, [case.get("domain") or urlsplit(u).hostname]):
        return False
    host = urlsplit(u).hostname
    return bool(
        "." in host
        and not re.fullmatch(r"[\d.]+", host)
        and not re.search(
            r"(?i)(?:^|\.)(?:localhost|internal|local|invalid|example|test|onion|google|yandex|bing|t\.me|vk|youtube|facebook|instagram|ok|dzen|pinterest|rutube)(?:\.|$)",
            host,
        )
        and not re.search(
            r"(?i)/(\.\.|%2e|sign[-_]?in|logout|admin|account|private|profile|personal|cart|basket|user|contacts?)(?:/|$)|%40|%5c|%00|@|[{}<>]|[A-Za-z0-9_-]{72,}",
            u,
        )
    )


def clip(s, n):
    if not isinstance(s, str):
        return None
    s = re.sub(r"(?i)\bhttps?://\S+|[\w.+-]+@[\w.-]+\.\w+|\+?\d[\d() \-]{9,}\d|[A-Za-z0-9_=-]{48,}", "[…]", s)
    return " ".join(s.split())[:n]


def projection(case, raw):
    first = {}
    result = []
    for pos, r in enumerate(raw[: CFG["long"]], 1):
        r = r if isinstance(r, dict) else {}
        u = clean(r.get("url"))
        cid = "u-" + sha(u)[:20] if u else None
        if cid:
            first.setdefault(cid, (pos, len(first) + 1))
        start, order = first.get(cid, (None, None))
        usable = bool(u and valid_url(u, case) and r.get("title") != "Internal Error")
        data = dict(
            pos=pos,
            id=cid,
            first=start,
            unique=order,
            permitted=usable,
            fields=sorted(r),
            url_hash=sha(r["url"]) if isinstance(r.get("url"), str) else None,
            url=u if usable else None,
            original=r.get("url") if usable else None,
        )
        for f, n in [("title", 120), ("snippet", 220)]:
            s = r.get(f)
            data[f] = clip(s, n) if usable else None
            data[f + "_raw"] = sha(s) if isinstance(s, str) else None
            data[f + "_cut"] = s != data[f] if isinstance(s, str) else None
        result.append(data)
    return result


def fold(s):
    return unicodedata.normalize("NFKC", s or "").casefold().replace("ё", "е").replace("\xad", "")


def compact(s):
    return re.sub(r"[^а-яa-z0-9]+", "", fold(s))


def score(case, x):
    u = urlsplit(x["url"])
    path = fold(unquote(u.path))
    pdf = bool(re.search(r"\.pdf$", path))
    brand = any(len(compact(b)) >= 3 and compact(b) in compact(u.hostname) for b in case["brand"])
    form = (
        6
        if (case["format"] == "pdf" and pdf)
        else 2
        if (case["format"] == "html" and not pdf)
        else -4
        if pdf
        else 0
    )
    s3 = 8 * int(bool(case.get("domain") and within(x["url"], case["domain"]))) + 4 * int(brand) + form
    title = fold(x["title"])
    text = fold(x["snippet"])
    words = set(re.findall("[а-яa-z0-9]{4,}", fold(case["query"])))

    def match(s):
        return min(4, sum(w in s for w in words))

    exact = any(
        re.search(r"(?<![0-9])" + re.escape(fold(v)) + r"(?![0-9])", s)
        if re.fullmatch(r"\d+\.\d+", v)
        else compact(v) in compact(s)
        for v in case["code"]
        for s in (path, title, text)
    )
    s4 = s3 + (12 if exact else -6 if case["code"] else 0) + match(path) + 2 * match(title) + match(text)
    return s3, s4


def features(case, items):
    out = []
    for x in items:
        y = {k: x[k] for k in ("pos", "id", "first", "unique", "permitted")}
        for f in ("url", "title", "snippet"):
            y[f + "_hash"] = sha(x[f]) if x.get(f) is not None else None
        if x["permitted"]:
            y["s3"], y["s4"] = score(case, x)
        out.append(y)
    return out


def candidates(items, depth, rule):
    unique = [x for x in items[: DEPTH[depth]] if x["id"] and x["first"] == x["pos"]]
    if rule == "U1":
        return unique
    xs = [x for x in unique if x["permitted"]]
    if rule in ("U3", "U4", "U6"):
        key = "s3" if rule == "U3" else "s4"
        xs.sort(key=lambda x: (-x[key], x["pos"], x["id"]))
    if rule == "U6":
        xs = sorted(xs[: CFG["M"]], key=lambda x: x["pos"])
    return xs


def payload(case, items, depth, rule):
    view = features(case, items)
    xs = candidates(view, depth, rule)
    if rule in ("U5", "U6"):
        public = {k: v for k, v in case.items() if k != "id"}
        data = [{k: items[x["pos"] - 1][k] for k in ("id", "pos", "url", "title", "snippet")} for x in xs]
        return PROMPT["rank"] + dump(dict(task=public, candidates=data)), xs
    fields = {
        "U1": ["id", "pos", "url_hash"],
        "U2": ["id", "pos", "permitted", "url_hash"],
        "U3": ["id", "pos", "permitted", "url_hash", "s3"],
        "U4": ["id", "pos", "permitted", "url_hash", "title_hash", "snippet_hash", "s3", "s4"],
    }[rule]
    return dump(dict(task=case, candidates=[{k: x.get(k) for k in fields} for x in view[: DEPTH[depth]]])), xs


def validate(answer, ids):
    try:
        v = json.loads(answer)
    except ValueError:
        return "invalid_json", []
    if not isinstance(v, dict) or set(v) != {"ids"} or not isinstance(v["ids"], list):
        return "invalid_shape", []
    got = v["ids"]
    if len(got) > K:
        return "too_many", []
    if not all(isinstance(x, str) for x in got):
        return "invalid_shape", []
    if len(set(got)) != len(got):
        return "duplicate_id", []
    if not set(got) <= set(ids):
        return "unknown_id", []
    return ("chosen" if got else "abstained"), got


def jobs():
    for depth, repeat in [("main", 1), ("main", 2), ("full", 1)]:
        for i, c in enumerate(CASES):
            order = RULES if (i + repeat) % 2 else RULES[::-1]
            for u in order:
                yield f"{depth}-{c}-{u}-{repeat}", depth, c, u, repeat


def search_state(turn, events, requested):
    if turn != "ok":
        return turn
    if len(events) != 1:
        return "no_event" if not events else "multiple_actions"
    x = events[0]
    if x["error"]:
        return "tool_error"
    if x["type"] != "search" or x["queries"] != [requested]:
        return "off_query"
    if not isinstance(x["results"], list):
        return "missing_results"
    if not x["results"]:
        return "empty"
    if not any(
        isinstance(y, dict) and y.get("url") and ("title" in y or "snippet" in y) for y in x["results"]
    ):
        return "fields_missing"
    return "ok"


def unique_charges(ledger, paths):
    seen = sorted({op for path in paths for op in path})
    return [ledger[k] for k in seen]
