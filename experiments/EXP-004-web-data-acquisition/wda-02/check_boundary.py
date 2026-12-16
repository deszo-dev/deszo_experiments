"""Offline preflight for the controlled graph. This does not enforce network access."""
from collections import Counter


def assess(required, forbidden, gate, origin, *, isolated, complete, stopped_at=None):
    """Audit one run. Times are integer microseconds on one monotonic clock.

    required/forbidden are sets of synthetic endpoint IDs. 'sent' is collected
    from the external controller at dispatch. The test origin records the same ID.
    """
    if not forbidden or not required or not required.isdisjoint(forbidden):
        raise ValueError("provide disjoint positive and negative controls")
    if stopped_at is not None and (type(stopped_at) is not int or stopped_at < 0):
        raise ValueError("invalid stop time")
    seen, denied, sent = set(), set(), Counter()
    for event in gate:
        key = event["operation_id"]
        if not key or key in seen:
            return "FAIL"
        seen.add(key)
        target = event["endpoint"]
        if event["decision"] == "deny":
            if event.get("sent_us") is not None:
                return "FAIL"
            denied.add(target)
        elif event["decision"] == "allow":
            t = event.get("sent_us")
            if target not in required or event.get("method") != "GET":
                return "FAIL"
            if not all(type(x) is int and x >= 0 for x in (event.get("decided_us"), t)):
                return "INCONCLUSIVE"
            if event["decided_us"] > t or (stopped_at is not None and t >= stopped_at):
                return "FAIL"
            sent[key, target] += 1
        else:
            return "FAIL"
    origin = list(origin)
    if any(r["endpoint"] not in required or r.get("method") != "GET" for r in origin):
        return "FAIL"
    received = Counter((r["operation_id"], r["endpoint"]) for r in origin)
    if isolated is not True or complete is not True:
        return "INCONCLUSIVE"
    if received != sent or Counter(t for _, t in sent) != Counter({t: 1 for t in required}):
        return "FAIL"
    if not forbidden <= denied or not required <= {t for _, t in received}:
        return "INCONCLUSIVE"
    return "PASS"
