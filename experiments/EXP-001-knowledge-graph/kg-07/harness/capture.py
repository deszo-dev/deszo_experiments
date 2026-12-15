"""Reconcile permitted public receipts and materialize a private review queue."""

from collections import Counter
import re
import sys

import fetch
from common import PRIVATE, read, require, save, sha, digest, now, encode
from live import frozen, stamp, P, safe_url
from record import validate, checked_revision

PINS = [
    "kg-07/harness/" + name
    for name in (
        "capture.py",
        "web_host.js",
        "fetch.py",
        "common.py",
        "record.py",
        "live.py",
    )
] + ["kg-07/plan-v1.json", "kg-07/schemas"]
ZERO = dict(
    llm_calls=0,
    input_tokens=0,
    cached_tokens=0,
    output_tokens=0,
    normalization_minutes=None,
    review_minutes=None,
    retries=0,
)


def ledger(
    request, op, ans, *, scenario="actual", shadow=False, extracted=0, pending=0
):
    units = dict(
        **ZERO,
        search_calls=int(op == "search"),
        fetch_calls=int(op == "fetch"),
        extract_calls=extracted,
        review_queue=pending,
        errors=int(ans["status"] == "FAILED"),
        elapsed_s=(
            stamp(ans.get("fetched_at") or ans.get("received_at"))
            - stamp(request["requested_at"])
        ).total_seconds(),
    )
    row = dict(
        schema="Ledger/1",
        research_id=request["research_id"],
        category=scenario,
        provider=request["provider"],
        model=None,
        currency="RUB",
        unit="included_" + op,
        quantity=1,
        price=0,
        tariff_source=P["price_manifest"]["source"],
        tariff_date=P["approved_at"][:10],
        actual_cost=0 if scenario == "actual" else None,
        estimated_cost=None,
        counterfactual_cost=0 if scenario == "counterfactual" else None,
        usage=units,
        shadow=shadow,
        request_id=request["id"],
        receipt_id=ans["id"],
    )
    row["event_id"] = digest(row)
    return validate(row)


def check_search(req, res, basis):
    require(
        basis.items() <= req.items()
        and req["schema"] == "SearchRequest/1"
        and res["schema"] == "SearchResponseReceipt/1"
        and res["request_id"] == req["id"]
        and res["status"] in ("PARTIAL", "FAILED")
        and not res["complete"]
        and res["price"] == 0
        and res["version_state"] == "UNKNOWN"
        and res["version"] is None
        and res["usage"] == dict(search=1, fetch=0, external_llm=0)
        and res["bounds"] == [0, len(res["items"])]
        and len(res["items"]) <= 10
        and all(
            safe_url(r["url"]) == r["url"] and 1 <= r["rank"] <= 10
            for r in res["items"]
        ),
        "search contract",
    )


def reconcile(d):
    data = frozen(d)
    opened = read(d / "opened.json")
    require(stamp(now()) < stamp(opened["retain_until"]), "retention expired")
    require(
        (stamp(opened["retain_until"]) - stamp(opened["started"])).total_seconds()
        <= 30 * 86400,
        "excess retention",
    )
    rows = fetch.plan(d)
    require(rows == read(d / "fetch-plan.json"), "unbound fetch plan")
    allowed = fetch.sites(d)
    commands = []
    events = []
    proposals = []
    stats = Counter()
    stamp_prev = opened["started"]
    for op, plan in [("search", data["queries"]), ("fetch", rows)]:
        require(
            len(plan) <= P["max_" + op + "_calls"] - P["shadow_reserve"][op], "budget"
        )
        for i, basis in enumerate(plan):
            key = d / f"active-{op}-{i:03}"
            if op == "fetch":
                hold = fetch.deferred(d, rows, i)
                if hold:
                    require(
                        read(key.with_suffix(".deferred")) == hold, "missing deferral"
                    )
                    stats["fetch_deferred"] += 1
                    continue
            req = fetch.sealed(key.with_suffix(".request"), op == "search")
            res = fetch.sealed(key.with_suffix(".response"))
            end = res.get("received_at") or res.get("fetched_at")
            require(
                stamp(stamp_prev) <= stamp(req["requested_at"]) <= stamp(end),
                "noncausal receipt",
            )
            require(
                0
                <= (
                    stamp(req["requested_at"]) - stamp(opened["started"])
                ).total_seconds()
                < P["max_wall_seconds"],
                "wall stop",
            )
            stamp_prev = end
            proposed = None
            if op == "search":
                check_search(req, res, basis)
                stats["retained_url_hits"] += len(res["items"])
                stats["discovery" if req["discovery"] else "targeted"] += 1
            else:
                require(
                    basis.items() <= req.items()
                    and req["id"] == res["request_id"]
                    and res["url"] == req["url"]
                    and res["retention"] == opened["retain_until"]
                    and res["status"] in ("PARTIAL", "FAILED")
                    and res["version_state"] == "UNKNOWN",
                    "fetch contract",
                )
                if res["status"] != "FAILED":
                    require(
                        res["final_url"]
                        and fetch.eligible(res["final_url"])
                        and fetch.urlsplit(res["final_url"]).hostname
                        == allowed[req["cohort"]],
                        "origin changed",
                    )
                proposed = fetch.proposal(d, req, res)
                if proposed:
                    proposals.append(proposed)
                stats["identity_on_page"] += int(res["identity_marker"])
            stats[op + "_" + res["status"]] += 1
            stats[op + "_calls"] += 1
            events.append(
                ledger(
                    req,
                    op,
                    res,
                    extracted=int(op == "fetch" and res["status"] != "FAILED"),
                    pending=int(bool(proposed)),
                )
            )
            commands.append(
                dict(
                    key=key.name,
                    request=req["id"],
                    response=res["id"],
                    proposal=proposed["id"] if proposed else None,
                    disposition=(
                        "PENDING"
                        if proposed
                        else (
                            "FAILED"
                            if res["status"] == "FAILED"
                            else "NO_ADMISSIBLE_CLAIM"
                        )
                    ),
                )
            )
    require(
        len(commands)
        == len(list(d.glob("*.request")))
        == len(list(d.glob("*.response"))),
        "unaccounted requests",
    )
    require(len(events) == len(set(x["event_id"] for x in events)), "reused request")
    valid = {x["id"] for x in proposals}
    require(
        len(valid) == len(proposals)
        and all(x["decision"] == "PENDING" for x in proposals),
        "unexpected admission",
    )
    elapsed = (stamp(stamp_prev) - stamp(opened["started"])).total_seconds()
    require(elapsed <= P["max_wall_seconds"], "receipt after deadline")
    summary = dict(
        start=opened["started"],
        end=stamp_prev,
        elapsed=elapsed,
        companies=20,
        domains_approved=len(allowed),
        domains_unresolved=20 - len(allowed),
        reviewed_links=len(read(d / "domain-review.json")["decisions"]),
        approved_links=len(allowed),
        proposals=len(proposals),
        human_reviews=0,
        admitted=0,
        source_status=dict(stats),
        search_version=dict(UNKNOWN=stats["search_calls"], UNCHANGED=0, CHANGED=0),
        paid_incremental_RUB=sum(x["actual_cost"] for x in events),
        provider_internal_COGS=None,
        known_extra_cost=0,
        internal_labor=None,
        trial_tokens=0,
        external_llm=0,
        max_concurrency=1,
        shadow_spent=0,
        reserve=P["shadow_reserve"],
        error_count=sum(x["usage"]["errors"] for x in events),
        retention=opened["retain_until"],
        corpus=sha((d / "frozen.json").read_bytes()),
        receipts=digest(commands),
        ledger=digest(events),
        queue=digest(proposals),
    )
    return dict(summary=summary, sources=commands, ledger=events, proposals=proposals)


def close(d):
    revision = checked_revision(PINS)
    records = reconcile(d)
    require(not (d / "closed.json").exists(), "already closed")
    for name, body in records.items():
        save(d / (name + ".json"), body)
    save(d / "closed.json", dict(ended=now(), commit=revision, digest=digest(records)))
    return verify_capture(d)


def verify_capture(d):
    close = read(d / "closed.json")
    records = reconcile(d)
    require(
        close["digest"] == digest(records)
        and all(read(d / (name + ".json")) == v for name, v in records.items()),
        "capture drift",
    )
    return records["summary"]


def purge(name, *, clock=None):
    """Expire only a named, ignored KG-07 corpus plus registered local derivatives."""
    from common import git, ROOT

    require(re.fullmatch(r"live-[a-f0-9]{12}", name), "invalid run")
    d = PRIVATE / name
    allowed = ROOT.resolve() / "runs" / "local" / "kg-07"
    require(
        PRIVATE.resolve() == allowed
        and d.resolve() == allowed / name
        and not d.is_symlink(),
        "bad location",
    )
    opened = read(d / "opened.json")
    require(
        stamp(clock or now()) >= stamp(opened["retain_until"]), "retention not elapsed"
    )
    paths = [d]
    for extra in PRIVATE.glob("paired-*"):
        if (extra / "plan.json").exists() and read(extra / "plan.json")["live"] == name:
            paths.append(extra)
    entries = []
    for directory in paths:
        require(
            directory.resolve().parent == allowed
            and directory.resolve() == directory
            and not directory.is_symlink()
            and git(
                "check-ignore", "--", str(directory.relative_to(ROOT) / "trial.in")
            ),
            "unsafe derivative",
        )
        for p in directory.iterdir():
            require(
                p.is_file() and not p.is_symlink() and p.resolve().parent == directory,
                "unexpected entry",
            )
            entries.append(p)
    for path in sorted(entries, key=lambda f: f.name == "opened.json"):
        path.unlink()
    for folder in paths:
        folder.rmdir()
    return dict(expired_files=len(entries), directories=len(paths))


if __name__ == "__main__":
    op, name = sys.argv[1:]
    require(re.fullmatch("live-[0-9a-f]{12}", name), "unknown corpus")
    if op == "purge":
        result = purge(name)
    else:
        result = {"close": close, "verify": verify_capture}[op](PRIVATE / name)
    print(encode(result).decode())
