"""Make an unranked work list. No searches, DNS, document reads or network clients."""

from core import (
    CASES,
    LOCAL,
    ROOT,
    check_freeze,
    js,
    jsonl,
    read,
    require,
    rows,
    sha,
    valid_url,
    within,
    write,
)
from runner import pinned


def work():
    check_freeze()
    freeze = pinned("choices.sha256")
    require(freeze == pinned("choices.jsonl"), "different commits")
    require(read(ROOT / "choices.sha256").split()[0] == sha(read(ROOT / "choices.jsonl")), "manifest")
    known = {x["case_id"]: x for x in rows(ROOT / "snapshots.jsonl")}
    oracle = js(ROOT / "oracle.json")
    tasks = {}
    audit = {}
    for row in rows(ROOT / "choices.jsonl"):
        c = row["case_id"]
        private = js(LOCAL / "snapshots" / (c + ".json"))
        require(sha(private) == known[c]["snapshot_sha"], "snapshot hash")
        for pick in row["picks"]:
            ident = pick["id"]
            key = c, ident
            if key in audit:
                continue
            x = private["items"][pick["pos"] - 1]
            require(x["id"] == ident and x["permitted"] == pick["permitted"], "candidate mismatch")
            u = x.get("url")
            decision = "accepted"
            if not pick["permitted"] or not valid_url(u, CASES[c]):
                decision = "policy"
            elif not oracle[c][0]:
                decision = "negative_control"
            elif not any(within(u, d) for d in oracle[c][0]):
                decision = "outside_publisher"
            else:
                require("u-" + sha(u)[:20] == ident, "candidate link")
                tasks.setdefault(u, set()).add(c)
            audit[key] = dict(case_id=c, source_id=ident, access=decision)
    blind = [dict(url=u, source_id="u-" + sha(u)[:20], requirements=sorted(tasks[u])) for u in sorted(tasks)]
    write(LOCAL / "blind.jsonl", jsonl(blind), exclusive=True)
    write(ROOT / "scope.jsonl", jsonl(audit[k] for k in sorted(audit)), exclusive=True)
    write(ROOT / "blind.sha256", sha(jsonl(blind)) + "  blind.jsonl\n", exclusive=True)
    print(f"{len(audit)} task/URL combinations, {len(blind)} distinct URLs for independent verification.")


if __name__ == "__main__":
    work()
