"""Offline sensitivity analysis. No editing of the original decisions or ledger."""
import json
from core import ROOT, RULES, require, rows, sha
from evaluate import Experiment


def sensitivity():
    run = Experiment()
    policy = {x["url"]: x for x in rows(ROOT.parent / "wda-01/results/robots.jsonl")}
    controls = [x for x in run.ops.values() if x["kind"] == "robots" and x.get("http") == 200
                and x.get("mime") == "text/html"]
    for check in controls:
        peer, = [p for url, p in policy.items() if sha(url) == check["url_sha256"]]
        require(peer["document"] == {k: check[k] for k in ("bytes", "sha256")}, "policy body mismatch")
    blocked = {x["operation_id"] for x in controls}
    affected = {k: v for k, v in run.docs.items() if blocked.intersection(v["trace"])}
    ops = {op for d in affected.values() for op in d["trace"] if run.ops[op]["kind"] == "fetch"}
    require(ops == {"get-10", "get-26", "get-27"}, "different cohort")
    require({c for d in affected.values() for c in d["requirements"]} == {"A3", "A5"}, "overlap with T")
    # Compute coverage bounds only. Historical charges stay attached to their original operations.
    for d in affected.values():
        for decision in d["decisions"].values():
            decision["state"] = "unknown"
    bounds = {}
    for group in ("A", "T"):
        bounds[group] = {}
        for u in RULES:
            trials = [run.trial(key) for key in run.pick
                      if key[:2] == ("main", 1) and key[2].startswith(group) and key[3] == u]
            bounds[group][u] = [sum(t[k] for t in trials) for k in ("lower", "upper")]
    return dict(html_robots=sorted(blocked), affected_gets=sorted(ops),
                observed_bytes=sum(run.ops[k]["bytes"] for k in ops), sensitivity=bounds)


if __name__ == "__main__":
    print(json.dumps(sensitivity(), indent=2))
