"""Build the URL pool and blind reference input. No external requests."""

import copy
from collections import defaultdict

from checktext import tool_check
from lab import (
    CASES,
    LOCAL,
    ROOT,
    clean,
    dump,
    jobs,
    js,
    now,
    safe_url,
    select,
    sha,
    write,
)

ORACLE = js(ROOT / "oracle.json")
POOL = LOCAL / "pool.json"
FIRST = LOCAL / "tool_checks.json"
ORIGINS = LOCAL / "mapping.json"


def criterion(case):
    return ORACLE[ORACLE[case].get("same", case)]


def source(u):
    return "u-" + sha(u)[:20]


def allowed(case, url):
    return safe_url(url, criterion(case)["hosts"])


def marker(row, op):
    """Join only one hook from the same process by numeric step and name."""
    step = op.get("step")
    name = op.get("name")
    matches = [
        h
        for h in row.get("hooks", [])
        if isinstance(step, int) and h["step"] == step and name and h["name"] == name
    ]
    if len(matches) != 1 or sum(x.get("step") == step for x in row["calls"].values()) != 1:
        return None
    return matches[0]


def hooked(raw):
    r = copy.deepcopy(raw)
    r["system"] = "S4"
    for op in r["calls"].values():
        h = marker(raw, op)
        op["state"] = h["state"] if h else "unpaired"
        op["payload"] = h["payload"] if h else None
        op["error"] = h["error"] if h else None
        op["text"] = ""
        links = [clean(u.rstrip(".,;:!?'*")) for u in h["urls"]] if h else []
        op["results"] = [dict(url=y, keys=["result"]) for y in dict.fromkeys(links) if y]
    return r


def variants():
    for run, case, rep, system in jobs():
        r = js(LOCAL / "runs" / (run + ".json"))
        yield r
        if system == "S3":
            yield hooked(r)


def pool():
    origins = defaultdict(list)
    checks = {}
    cases = defaultdict(set)
    for r in variants():
        c = r["case_id"]
        if c.startswith("C"):
            if r["status"] != "skipped":
                checks[r["run_id"] + "." + r["system"]] = tool_check(r)
            chosen = [(CASES[c]["url"], ("input", None))]
        elif c.startswith(("A", "B")) or c == "D1":
            chosen = select(r)
        else:
            chosen = []
        for u, (op, pos) in chosen:
            origins[u].append(
                dict(
                    case_id=c,
                    run_id=r["run_id"],
                    system=r["system"],
                    operation_id=op,
                    position=pos if r["system"] in ("S1", "S2") else None,
                    allowed=allowed(c, u),
                )
            )
            cases[u].add(c)
    # Persist the event-only result before any network reading by the verifier.
    write(FIRST, dump(dict(at=now(), checks=checks)))
    write(ORIGINS, dump(origins))
    blind = [
        dict(url=u, cases=sorted(cases[u])) for u in sorted(cases) if any(allowed(c, u) for c in cases[u])
    ]
    write(POOL, dump(blind))
    print("Unique observed", len(cases), "eligible", len(blind))


if __name__ == "__main__":
    pool()
