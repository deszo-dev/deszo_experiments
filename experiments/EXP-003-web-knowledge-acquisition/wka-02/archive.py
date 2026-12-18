"""Read the pilot seal and versions in the curator's process. Never issue a turn."""

from collections import Counter
from decimal import Decimal
import sys
from contract import VAULT, check, make, read, sha, dump, envelope, live, trusted
from common import packet, save, utc
from evaluate import normal, number, scale, covers
from fiction import order, suite, U
import launch

GOLD = VAULT / "evaluator" / "reference.json"
LINKS = VAULT / "evaluator" / "positions.json"
METHOD = launch.PROBE_FILES + ["archive.py", "rules.py"]


def reference(item, req):
    """Pre-decision record. No agreement by consulting V1, V2 or V3."""
    a = item["answer"]
    if not a:
        return dict(truth="missing", pilot="missing", raw="missing", judge=False)
    score = item["score"]
    old = "accept" if score["proved"] else "reject"
    raw = "accept" if not item["raw"] else "reject"
    gold = item["gold"]
    if gold["series"] == "F":
        truth = gold["assertion"]
        check(
            truth and gold["outcome"] == "supported" and gold["kind"] == "direct",
            "unexpected F",
        )
        cell = number(a["value"])
        valid = (
            a["decision"] == "supported"
            and a["identity"] == "unresolved"
            and a["mention"] == req["blocks"][0]["text"]
            and normal(a["subject"]) == normal(req["subject"])
            and a["reason"].strip()
            and cell is not None
            and Decimal(cell) == Decimal(truth["value"])
            and a["scale"] == scale(truth["unit"])
            and all(
                normal(a[k]) == normal(truth[k])
                for k in (
                    "role",
                    "relation",
                    "unit",
                    "scope",
                    "modality",
                    "polarity",
                    "time",
                )
            )
            and all(h["match"] == "exact" for h in item["hits"])
            and covers(item["hits"], gold["evidence"])
        )
        result = "accept" if valid else "reject"
        return dict(
            truth=result if result == old else "disputed",
            pilot=old,
            raw=raw,
            judge=False,
        )
    check(gold["series"] == "I", "foreign series")
    disputed = set(item["raw"]) != set(score["errors"])
    return dict(
        truth="disputed" if disputed else old, pilot=old, raw=raw, judge=disputed
    )


def costs(history):
    u = [r["usage"] for r in history if r.get("usage")]
    return dict(
        attempts=len(history),
        calls=sum(r["sent"] for r in history),
        input=sum(v["inputTokens"] for v in u),
        cached=sum(v["cachedInputTokens"] for v in u),
        output=sum(v["outputTokens"] for v in u),
        elapsed_ms=sum(
            round(r["elapsed"] * 1000) if "elapsed" in r else r["elapsed_ms"]
            for r in history
        ),
        missing_usage=sum(r["sent"] and not r["usage"] for r in history),
    )


def archive():
    live()
    launch.permit()
    import offline
    from schedule import approved, request_for
    from review import blinded, decisions_for, NOTES

    frozen, seal, groups, cases = offline.audit()
    votes = decisions_for(blinded(cases), read(NOTES))
    check(votes == read(offline.DECISIONS), "review")
    detail = offline.review(groups, cases, votes)
    check(detail == read(offline.DETAIL), "scores")
    plan, allowed = approved()
    rows = []
    for group, g in zip(groups, plan, strict=True):
        for m, d in group["modes"].items():
            for j in g["calls"][m]:
                req = packet(request_for(j, allowed))
                history = [r for r in d["logs"] if r["name"] == j["name"]]
                for t in req["tasks"]:
                    x = d["answers"][t["id"]]
                    check(
                        x["call"] == j["name"]
                        and t["requirement"] == x["gold"]["requirement"],
                        "question",
                    )
                    a = x["answer"]
                    p = make(req, t, a) if a else None
                    credit = g["credit"] if g["series"] != "F" else ""
                    if p:
                        envelope(
                            p, version=j["version"], digest=g["sha"], credit=credit
                        )
                    rows.append(
                        dict(
                            id=x["label"],
                            family=g["family"],
                            group=g["group"],
                            parent="",
                            series="F" if g["series"] == "F" else "I",
                            mode=m,
                            packet=p,
                            credit=credit,
                            block="" if p else "missing",
                            conflict=None,
                            coverage=U,
                            cls=x["score"]["expected"],
                            fact=x["score"]["truth"] or "",
                            extraction=costs(history),
                            call=j["name"],
                            n=len(req["tasks"]),
                            original_errors=x["raw"],
                            reviewed_errors=x["score"]["errors"],
                            **reference(x, req)
                        )
                    )
    check(
        len(rows) == 558
        and sum(bool(r["packet"]) for r in rows) == 548
        and len({r["id"] for r in rows}) == 558
        and len({r["call"] for r in rows}) == 353,
        "coverage",
    )
    return order(rows), dict(
        frozen=sha(dump(frozen)), seal=sha(dump(seal)), details=sha(dump(detail))
    )


def gate(r):
    p = r["packet"]
    if p is None:
        check(r["block"] == "missing", "absent")
        return None
    reason = r["block"]
    try:
        raw = envelope(
            p,
            allow=reason != "rights",
            version="" if reason == "version" else p["version"],
            digest="" if reason == "hash" else p["digest"],
            credit=r["credit"],
        )
    except ValueError as exc:
        check(
            reason in ("version", "hash", "rights")
            and str(exc) == ("rights" if reason == "rights" else "version"),
            "unexpected input rejection",
        )
        return None
    check(not reason, "allowed forbidden data")
    if r["conflict"]:
        alt = r["conflict"]
        envelope(alt, version=alt["version"], digest=alt["digest"])
        check(
            alt["version"] != p["version"]
            and alt["subject"] == p["subject"]
            and alt["requirement"] == p["requirement"]
            and alt["candidate"]["polarity"] != p["candidate"]["polarity"]
            and alt["candidate"]["time"] == p["candidate"]["time"],
            "conflict evidence",
        )
    return raw


def prepare(rows, write=False):
    q = []
    links = {r["id"]: {} for r in rows}
    for stage in ("controls", "judge", "dev"):
        for r in rows:
            if stage == "controls" and r["series"] in ("F", "I"):
                continue
            if stage == "judge" and not r.get("judge"):
                continue
            if stage == "dev" and r["series"] not in ("F", "I"):
                continue
            raw = gate(r)
            if raw is None:
                continue
            job = launch.bound(raw, stage, r["credit"])
            links[r["id"]][stage] = len(q) + 2
            if write:
                launch.write_once(VAULT / "inputs" / job["hash"], raw)
            q.append(job)
    return q, links


def offline_guard(event, args):
    if event.startswith(("socket.", "subprocess.", "os.system")):
        raise PermissionError("offline")


def main():
    import argparse

    p = argparse.ArgumentParser()
    p.add_argument("--register", action="store_true")
    args = p.parse_args()
    if args.register:
        check(not launch.REGISTER.exists(), "registered")
        registration = launch.freeze(METHOD)
        probes = launch.verify_probe()
    sys.addaudithook(offline_guard)
    launch.check_public()
    controls = suite()
    cases, info = archive()
    rows = controls + cases
    q, links = prepare(rows, write=args.register)
    print(
        "Archive positions",
        len(cases),
        "references",
        Counter(r["truth"] for r in cases),
        "controls",
        len(controls),
        "queue",
        Counter(j["kind"] for j in q),
    )
    for path, obj in [(GOLD, rows), (LINKS, links), (launch.QUEUE, q)]:
        if args.register:
            launch.write_once(path, dump(obj) + b"\n")
        if launch.REGISTER.exists():
            check(read(path) == obj, "private replay drift")
    if args.register:
        save(
            trusted(launch.REGISTER),
            dict(
                **registration,
                time=utc(),
                probes=probes,
                pilot=info,
                queue=sha(launch.QUEUE.read_bytes()),
                permit=launch.permit(),
                gold=sha(GOLD.read_bytes()),
                links=sha(LINKS.read_bytes())
            ),
        )


if __name__ == "__main__":
    main()
