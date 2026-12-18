"""Post-seal private decision replay. No client, report release or writes to P1."""

from collections import Counter, defaultdict
import sys

from archive import GOLD, LINKS, offline_guard, prepare, costs, gate
from contract import VAULT, read, sha, check, live, trusted, parse, dump
from launch import checked_queue, inventory, SEAL, REGISTER, ANS, write_once
from rules import ai, baseline, expected, hybrid, program, route, U


def assess(r, judge, review):
    truth = expected(r, judge)
    p = r["packet"]
    if not gate(r):
        missing = p is None
        decisions = [
            dict(
                decision="missing" if missing else "open",
                closure=U,
                reason=r["block"],
                technical=missing,
                versions=[],
                gap=dict(
                    field=r["block"],
                    scope="request",
                    reason=r["block"],
                    action="review_access" if not missing else "recover_input",
                ),
            )
        ] * 4
        routed = False
    else:
        c = r["conflict"]
        v0 = baseline(p, c)
        v1 = program(p, c)
        routed = route(v1)
        v2 = ai(p, review, c)
        decisions = [v0, v1, v2, hybrid(p, v1, v2)]
    return dict(
        truth=truth,
        coverage=r["coverage"],
        routed=routed,
        **{f"V{i}": v for i, v in enumerate(decisions)},
    )


def replay():
    check(SEAL.exists(), "still running or unsealed")
    live()
    seal = read(SEAL)
    check(seal["registration"] == sha(REGISTER.read_bytes()), "registration changed")
    reg = read(REGISTER)
    check(
        sha(GOLD.read_bytes()) == reg["gold"]
        and sha(LINKS.read_bytes()) == reg["links"],
        "reference changed",
    )
    q = checked_queue()
    rows, links = read(GOLD), read(LINKS)
    check(prepare(rows) == (q[2:], links), "schedule")
    logs, receipt, done = inventory(q)
    check(
        receipt == seal["inventory"]
        and len(done) == seal["positions"]
        and len(q) == seal["plan"],
        "seal",
    )
    responses = {}
    attempts = defaultdict(list)
    for name, r in logs:
        i = r["index"]
        attempts[i].append(r)
        if r["status"] == "ok":
            check(i not in responses, "repeated response")
            responses[i] = (ANS / name).read_bytes()

    def response(i, p):
        return parse(responses[i], p) if i in responses else None

    # Resolve the reference with the assessor only. Never consult the verifier for that purpose.
    judges = {r["id"]: response(links[r["id"]].get("judge"), r["packet"]) for r in rows}
    refs = {r["id"]: expected(r, judges[r["id"]]) for r in rows}
    dst = VAULT / "evaluator"
    write_once(trusted(dst / "adjudicated.json"), dump(refs))
    out = []
    for r in rows:
        key = r["id"]
        assigned = links[key]
        j = assigned.get("judge")
        v = assigned.get("dev", assigned.get("controls"))
        review = response(v, r["packet"])
        item = assess(r, judges[key], review)
        check(item["truth"] == refs[key], "adjudication drift")
        item.update(
            id=key,
            assessor_cost=costs(attempts[j]),
            verification_cost=costs(attempts[v]),
            original=r.get("pilot"),
            fact=r["fact"],
            series=r["series"],
            group=r["group"],
            family=r["family"],
        )
        out.append(item)
    write_once(trusted(dst / "decisions.json"), dump(out))
    print(
        "Replayed",
        len(rows),
        "positions. Responses by phase",
        Counter(q[i]["kind"] for i in responses),
    )
    print(
        "Technical gaps by variant",
        {v: sum(i[v]["technical"] for i in out) for v in ("V0", "V1", "V2", "V3")},
    )


if __name__ == "__main__":
    sys.addaudithook(offline_guard)
    replay()
