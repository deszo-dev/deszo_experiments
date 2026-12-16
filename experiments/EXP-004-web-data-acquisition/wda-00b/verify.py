"""Check the sealed run and regenerate its matrix in memory. Standard library only."""

import sys
from collections import defaultdict
from datetime import datetime


def offline(event, args):
    if event.startswith(("socket.", "subprocess.")) or event in {"os.system", "os.startfile"}:
        raise RuntimeError(event)


sys.addaudithook(offline)
# Install the network and process guard before loading any experiment modules.
import evaluate  # noqa: E402
import history  # noqa: E402
from core import (  # noqa: E402
    CASES,
    CFG,
    DEPTH,
    REPORT,
    ROOT,
    SCHEMA,
    K,
    candidates,
    check_freeze,
    jobs,
    js,
    query,
    read,
    require,
    rows,
    sha,
    valid_url,
    within,
    write,
)

SUMS = ROOT / "SHA256SUMS"


def manifest():
    files = [p for p in ROOT.iterdir() if p.is_file() and p != SUMS]
    files += [REPORT / ("WDA-00B." + ext) for ext in ("csv", "md")]
    items = [
        (p.relative_to(ROOT).as_posix() if p.parent == ROOT else "../reports/" + p.name, p) for p in files
    ]
    for name in ("robots_policy.py", "results/robots.jsonl"):
        items.append(("../wda-01/" + name, ROOT.parent / "wda-01" / name))
    return "".join(f"{sha(read(p))}  {name}\n" for name, p in sorted(items))


def session(r, search):
    require(r["guarded"] and r["auth"] == "chatgpt" and r["tools"] == 0, "isolation")
    require(r["status"] == "ok" and not r["errors"], "turn")
    require((r["model"], r["effort"]) == (CFG["model"], CFG["effort"]), "model")
    require(r["web"] == ("live" if search else "disabled") and r["actions"] == int(search), "actions")
    require(r["tokens"] == sys.modules["lab"].token_count(r["usage"]), "tokens")
    require(r["start"] <= r["requested"] <= r["end"], "time")
    require(r["request_bytes"] <= CFG["max_prompt_bytes"] and r["stream_bytes"] <= CFG["event_bytes"], "I/O")


def selections():
    check_freeze()
    require(history.reconstruct() == rows(ROOT / "history.jsonl"), "historical U1")
    shots = rows(ROOT / "snapshots.jsonl")
    require([s["case_id"] for s in shots] == list(CASES), "snapshot coverage")
    index = {x["case_id"]: x for x in shots}
    for c, s in index.items():
        session(s["search"], True)
        require(s["status"] == "ok" and s["queries"] == [[CASES[c]["query"]]], "query")
        require(s["operation_id"] == "search-" + c and s["input_sha"] == sha(query(c)), "input")
        require(s["snapshot_id"] == "snap-" + s["snapshot_sha"][:24], "snapshot id")
        require(s["retained"] == len(s["items"]) == min(s["raw_count"], CFG["long"]), "depth")
        require(s["truncated"] == (s["raw_count"] > CFG["long"]), "truncation")
        seen = {}
        for pos, x in enumerate(s["items"], 1):
            require(
                pos == x["pos"] and not ({"title", "url", "snippet", "original"} & x.keys()), "projection"
            )
            if x["id"]:
                seen.setdefault(x["id"], (pos, len(seen) + 1))
            require((x["first"], x["unique"]) == seen.get(x["id"], (None, None)), "order")
            if x["permitted"]:
                require("u-" + x["url_hash"][:20] == x["id"] and {"s3", "s4"} <= x.keys(), "features")
    usage = js(ROOT / "usage.json")
    digest = sha(read(ROOT / "choices.jsonl"))
    require(usage["manifest_sha"] == digest == read(ROOT / "choices.sha256").split()[0], "seal")
    require(usage["audit_sha"] == sha(read(ROOT / "snapshots.jsonl")), "audit")
    require(max(x["usedPercent"] for x in usage["before"]["windows"].values()) < 75, "quota")
    choices = rows(ROOT / "choices.jsonl")
    fields = ("operation_id", "depth", "case_id", "strategy", "repeat")
    require(list(jobs()) == [tuple(r[k] for k in fields) for r in choices], "assignments")
    req = {}
    prompts = {}
    calls = []
    features = {
        "U1": "id pos url_hash",
        "U2": "id pos permitted url_hash",
        "U3": "id pos permitted url_hash s3",
        "U4": "id pos permitted url_hash title_hash snippet_hash s3 s4",
    }
    for row in choices:
        c, u, depth = row["case_id"], row["strategy"], row["depth"]
        s = index[c]
        require(s["snapshot_id"] == row["snapshot_id"], "snapshot reference")
        pool = {x["id"]: x for x in candidates(s["items"], depth, u)}
        require(row["pool"] == list(pool), "pool")
        ids = [x["id"] for x in row["picks"]]
        require(len(set(ids)) == len(ids) <= K and set(ids) <= pool.keys(), "out-of-pool choice")
        for x in row["picks"]:
            require(x == {k: pool[x["id"]][k] for k in ("id", "pos", "unique", "permitted")}, "pick")
            req[c, x["id"]] = x["permitted"]
        if u in features:
            fields = features[u].split()
            data = [{k: x.get(k) for k in fields} for x in s["items"][: DEPTH[depth]]]
            require(sha(dict(task=CASES[c], candidates=data)) == row["input_sha"], "deterministic input")
            require(ids == list(pool)[:K] and row["schema_sha"] is None, "rule replay")
        else:
            key = (c, tuple(pool))
            require(row["schema_sha"] == sha(SCHEMA), "schema")
            require(prompts.setdefault(key, row["input_sha"]) == row["input_sha"], "repeated input")
        cost = row["cost"]
        if pool and u not in features:
            session(cost, False)
            calls.append(cost)
        else:
            require(cost["status"] == "local" and cost["actions"] == cost["tokens"] == 0, "local")
        require(row["outcome"] == ("chosen" if ids else "abstained" if pool else "empty_pool"), "outcome")
    require(
        max(s["search"]["end"] for s in shots) <= min(r["cost"]["start"] for r in choices),
        "search before rank",
    )
    a = {x["id"] for s in shots if s["case_id"].startswith("A") for x in s["items"] if x["id"]}
    require(
        not any(x["id"] in a for s in shots if s["case_id"].startswith("T") for x in s["items"]),
        "group overlap",
    )
    require(len(calls) <= CFG["rank_turns"] and len(shots) == CFG["search_turns"], "budget")
    require(sum(x["tokens"] for x in [s["search"] for s in shots] + calls) <= CFG["tokens"], "token budget")
    start = datetime.fromisoformat(min(s["search"]["start"] for s in shots))
    end = max(r["cost"]["end"] for r in choices)
    require((datetime.fromisoformat(end) - start).total_seconds() <= CFG["wall_s"], "window")
    return req, end


def documents(exp, req, end):
    scope = exp.scope
    oracle = js(ROOT / "oracle.json")
    require(len(scope) == len(rows(ROOT / "scope.jsonl")) and scope.keys() == req.keys(), "scope")
    contracts = defaultdict(set)
    for (c, sid), status in scope.items():
        if not req[c, sid]:
            require(status == "policy", "blocked")
        elif not oracle[c][0]:
            require(status == "negative_control", "negative")
        elif status == "accepted":
            contracts[sid].add(c)
        else:
            require(status == "outside_publisher", "access")
    require(
        len(exp.docs) == len(rows(ROOT / "documents.jsonl")) and exp.docs.keys() == contracts.keys(), "union"
    )
    require(min(d["started"] for d in exp.docs.values()) >= end, "retrieval before seal")
    require(len(exp.ops) + 1 == len(rows(ROOT / "operations.jsonl")), "operation ids")
    require(set(exp.ops) == {x["operation_id"] for x in exp.charges(exp.docs)}, "operation trace")
    gets = [x for x in exp.ops.values() if x["kind"] in ("robots", "fetch")]
    require(
        len(gets) == exp.batch["requests"] == len({x["url_sha256"] for x in gets}) <= CFG["fetch_requests"],
        "GETs",
    )
    require(min(x["started"] for x in gets) >= end, "early HTTP request")
    require(exp.batch["total_s"] <= CFG["fetch_window"], "verification window")
    require(sum(x["bytes"] for x in gets) == exp.batch["total_bytes"] <= CFG["fetch_total"], "traffic")
    require(max(x["bytes"] for x in gets) <= CFG["fetch_bytes"], "body cap")
    require(sum(x.get("disk_bytes", 0) for x in exp.ops.values()) == exp.batch["total_storage"], "disk")
    require(exp.batch["total_storage"] <= CFG["max_local_bytes"], "storage")
    review = js(ROOT / "review.json")
    manual = set()
    dev = {
        d[k]
        for d in exp.docs.values()
        if any(c.startswith("A") for c in d["requirements"])
        for k in ("input_sha", "final_sha", "sha256")
        if d[k]
    }
    for sid, d in exp.docs.items():
        require(sorted(contracts[sid]) == d["requirements"] == sorted(d["decisions"]), "contract")
        require(sid == "u-" + d["input_sha"][:20], "address id")
        trace = [exp.ops[x] for x in d["trace"] if exp.ops[x]["kind"] == "fetch"]
        require(len(trace) <= CFG["redirects"] + 1, "redirects")
        if trace:
            require(trace[0]["url_sha256"] == d["input_sha"], "initial")
            for src, dest in zip(trace, trace[1:]):
                require(src["target_sha256"] == dest["url_sha256"], "redirect")
        if d["sha256"]:
            op = trace[-1]
            require(any(exp.ops[x]["kind"] == "robots" for x in d["trace"]), "missing policy check")
            require(d["http"] == op["http"] == 200 and op["status"] == "ok", "HTTP")
            require(
                d["bytes"] == op["bytes"] and d["mime"] == op["mime"] and d["sha256"] == op["sha256"],
                "version",
            )
            require(
                sha(d["url"]) == d["input_sha"] and sha(d["final"]) == d["final_sha"] == op["url_sha256"],
                "final",
            )
            for c in d["requirements"]:
                for url in (d["url"], d["final"]):
                    require(valid_url(url, CASES[c]) and any(within(url, z) for z in oracle[c][0]), "issuer")
        else:
            require("url" not in d and d["final"] is None, "nonpublic")
        v = d["view"]
        if v:
            require(v["id"] == "view-" + v["sha256"][:20] and d["status"] == "ok", "view")
            require(exp.ops[d["parse_id"]]["status"] == "ok" and d["sha256"][:16] in d["parse_id"], "parse")
            offset = 0
            for _, a, b in v["blocks"]:
                require(offset == a <= b, "block")
                offset = b + 1
            require(offset == v["bytes"], "view length")
        for c, result in d["decisions"].items():
            base = d["preliminary"].get(c, dict(state="unknown", reason=d["status"]))
            if base["state"] == "review":
                key = c + ":" + sid
                manual.add(key)
                expected = review[key]
                require(expected["basis"] and expected["state"] in ("yes", "no", "unknown"), "review")
            elif d["status"] == "other_mime":
                expected = dict(state="no", reason="wrong_format")
            else:
                expected = base
            if c.startswith("T") and any(d[k] in dev for k in ("input_sha", "final_sha", "sha256")):
                expected = dict(state="unknown", reason="split_collision")
            require(result == expected, "decision")
            if result["state"] == "yes":
                require(d["sha256"] and v and base["language"] and base["all_terms"], "credit")
                require(result["block"] in {z[0] for z in v["blocks"]} - {"title"}, "context")
                require(
                    d["mime"] == {"html": "text/html", "pdf": "application/pdf"}[CASES[c]["format"]], "format"
                )
    require(manual == review.keys(), "review set")


def verify():
    req, end = selections()
    exp = evaluate.Experiment()
    documents(exp, req, end)
    receipt = js(ROOT / "audit.json")
    for field, name in [
        ("audit", "snapshots"),
        ("manifest", "choices"),
        ("scope", "scope"),
        ("documents", "documents"),
        ("operations", "operations"),
    ]:
        require(receipt[field + "_sha"] == sha(read(ROOT / (name + ".jsonl"))), "local audit receipt")
    require(receipt["blind_sha"] == read(ROOT / "blind.sha256").split()[0], "work list seal")
    versions = {x["sha256"] for x in exp.docs.values() if x["parse_id"]}
    views = {x["sha256"] for x in exp.docs.values() if x["view"]}
    require(len(versions) + len(views) == receipt["versions_and_views"], "local version count")
    require(
        receipt["checked_bytes"] == exp.batch["total_storage"]
        and receipt["requests"] == exp.batch["requests"],
        "audit totals",
    )
    require(receipt["inputs"] == len(exp.pick) and receipt["snapshots"] == len(exp.search), "audit inputs")
    require(js(ROOT / "calibration.json") == exp.calibration(), "calibration")
    for file, data in evaluate.build().items():
        require(read(file) == data, file.name)
    require(read(SUMS) == manifest(), "checksums")
    print(
        "OK",
        len(exp.h),
        "H,",
        len(exp.search),
        "snapshots,",
        len(exp.pick),
        "selections,",
        len(exp.docs),
        "documents,",
        len(exp.ops),
        "operations. CSV, metrics and manifest match.",
    )


if __name__ == "__main__":
    if sys.argv[1:] == ["--seal"]:
        write(SUMS, manifest())
    else:
        verify()
