"""Count public, observed actions only. One item may carry several queries."""
from collections import Counter
from datetime import datetime
from common import canonical, sha


def state(web):
    if "results" not in web:
        return "absent"
    val = web["results"]
    if val is None:
        return "null"
    if isinstance(val, list):
        return "array" if val else "empty"
    return "unexpected"


def count(events):
    by_id = {}
    missing_ids = 0
    phases = {"begin": Counter(), "end": Counter()}
    for event in events:
        if "web" not in event:
            continue
        w = event["web"]
        phases[event["phase"]][state(w)] += 1
        if not event.get("id"):
            missing_ids += 1
            continue
        k = event["id"]
        if event["phase"] == "end" or k not in by_id:
            by_id[k] = w
    actions = Counter()
    queries = []
    viewed = []
    for item in by_id.values():
        a = item.get("action") or {}
        kind = {"search": "search", "openPage": "open", "open_page": "open",
                "findInPage": "find", "find_in_page": "find"}.get(a.get("type"), "other")
        actions[kind] += 1
        if kind == "search":
            many = list(a.get("queries") or [])
            one = a.get("query") or (item.get("query") if not many else None)
            if one and one not in many:
                many.append(one)
            queries.extend(many)
        if a.get("url") and kind in ("open", "find"):
            viewed.append(a["url"])
    return dict(web=len(by_id), missing_id_events=missing_ids, search=actions["search"],
                open=actions["open"], find=actions["find"], unknown_action=actions["other"],
                queries=len(queries), viewed=viewed, results={k: dict(c) for k, c in phases.items()})


def usage(source):
    source = source or {}
    return {name: source.get(name, source.get(alias)) for name, alias in [
        ("input_tokens", "inputTokens"), ("cached_input_tokens", "cachedInputTokens"),
        ("output_tokens", "outputTokens"), ("reasoning_output_tokens", "reasoningOutputTokens")]}


def elapsed(info):
    if not info.get("started"):
        return None
    return round((datetime.fromisoformat(info["ended"]) -
                  datetime.fromisoformat(info["started"])).total_seconds(), 3)


def fingerprint(obj):
    return {"bytes": len(canonical(obj)), "sha256": sha(canonical(obj))}
