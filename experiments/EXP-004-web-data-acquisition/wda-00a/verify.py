"""Offline integrity and count checks. Only Python stdlib and public files."""

import sys


def no_io(event, args):
    if event in ("subprocess.Popen", "os.system", "socket.connect", "socket.getaddrinfo"):
        raise RuntimeError("the offline audit cannot use network or subprocesses")


sys.addaudithook(no_io)
import report  # noqa: E402  install the audit guard before importing the pipeline
from lab import (  # noqa: E402
    CASES,
    REF,
    REPORTS,
    ROOT,
    C,
    clean,
    jobs,
    js,
    lines,
    prompt,
    read,
    sha,
    token_count,
)

HASHES = ROOT / "SHA256SUMS"


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(path):
    return sha(read(path))


def checksums():
    paths = [p for p in ROOT.iterdir() if p.is_file() and p != HASHES]
    paths.extend([report.OUTPUT, REPORTS / "WDA-00A.md"])
    return "".join(f"{digest(p)}  {p.relative_to(ROOT.parent).as_posix()}\n" for p in sorted(paths))


def audit():
    frozen = js(ROOT / "inputs.json")
    for name, h in frozen["files"].items():
        need(digest(ROOT / name) == h, "input " + name)
    for name, h in frozen["wka"].items():
        need(digest(REF / name) == h, "reference " + name)
    need({k: sha(prompt(k)) for k in CASES if prompt(k)} == frozen["prompts"], "prompt drift")
    records = lines(ROOT / "receipts.jsonl")
    m = report.Matrix(records)
    need({a["system"] for a in m.by["access"]} == {"S6", "S7"}, "unavailable interfaces")
    tasks = m.by["task"]
    need([t["run_id"] for t in tasks] == frozen["order"] == [j[0] for j in jobs()], "queue")
    need(len({t["freeze"] for t in tasks}) == 1, "freeze")
    controls = {x["case_id"]: x for x in m.by["local_control"]}
    need(controls["D2"]["requests"] == 0 and controls["D2"]["status"] == "denied", "scope control")
    for k, cause in [("D4", "timeout"), ("D5", "cancelled")]:
        x = controls[k]
        need(not x["terminal"] and x["preserved"] == 1 and x["status"] == cause, "partial control")
    for t in tasks:
        rid, c, sysid = t["run_id"], t["case_id"], t["system"]
        if t["status"] == "skipped":
            need(t["reason"] is not None, "skip")
            continue
        need(t["prompt_sha256"] == frozen["prompts"][c], rid + " prompt")
        need(t["tokens"] == token_count(t["usage"]), rid + " tokens")
        need(len(m.find("model", rid, sysid)) == 1, rid + " model receipt")
        if sysid == "S2" and t["status"] == "ok":
            g = t["guard"]
            need(
                not (g["enabled"] or g["tools"] or g["configured_mcp"] or g["unexpected_mcp"]),
                rid + " isolation",
            )
        if sysid in ("S3", "S5") and t["status"] == "ok":
            need(t["init"]["permission"] == "request-review" and t["init"]["mcp"] == 0, rid + " review")
        for system in [sysid, "S4"] if sysid == "S3" else [sysid]:
            acts = m.find("operation", rid, system)
            opids = {x["operation_id"] for x in acts}
            need(len(opids) == len(acts), rid + " duplicated event")
            if system == "S4":
                primary = m.find("operation", rid, "S3")
                need([x["operation_id"] for x in primary] == [x["operation_id"] for x in acts], "hook link")
                for a, b in zip(primary, acts):
                    hook = a["hook"]
                    if hook["paired"]:
                        need(hook["step"] == b["step"] and hook["payload"] == b["payload"], "hook payload")
                        need(hook["url_ids"] == sorted(v["link"]["id"] for v in b["results"]), "hook url")
            picks = m.picks[rid, system]
            need(
                len(picks) <= C["K"] and len({s for s, o in picks}) == len(picks), rid + " K or duplicates"
            )
            for sid, origin in picks:
                op = origin["operation_id"]
                if op == "input":
                    need(c.startswith("C") and sid == "u-" + sha(CASES[c]["url"])[:20], "C input")
                elif op == "model":
                    links = m.find("model", rid, sysid)[0]["links"]
                    need(sid in {link["id"] for link in links}, "answer link")
                    need(sid not in m.linksets[(rid, system)], "wrong model-only flag")
                else:
                    need(op in opids, rid + " operation link")
                    x = next(a for a in acts if a["operation_id"] == op)
                    need(x["action"] == "search" and x["done"] and not x.get("error"), "invalid action")
                    found = [
                        (i, y["link"])
                        for i, y in enumerate(x["results"], 1)
                        if y.get("link") and y["link"]["id"] == sid
                    ]
                    need(found and found[0][1]["eligible"] == origin["allowed"], "lost link")
                    if origin["position"] is not None:
                        need(found[0][0] == origin["position"], "rank")
            if c.startswith("C"):
                need(len(m.find("check_tool", rid, system)) == 1, "C tool check")
                ref = m.find("check_copy", rid, sysid)[0]
                if ref["quote"]:
                    doc = m.docs[ref["source_id"]]
                    need(doc["sha256"] == ref["source_sha256"], "C version")
                    need(doc["view"]["sha256"] == ref["representation_sha256"], "C view")
                    x, y = ref["hit"]["range"]
                    need(0 <= x < y <= doc["view"]["bytes"], "C coordinates")
                    need(
                        any(k == ref["block"] and lo <= x < y <= hi for k, lo, hi in doc["view"]["blocks"]),
                        "block",
                    )
    need(len(m.docs) == len(m.by["document"]), "repeat document")
    allow = {x["source_id"]: x for x in m.by["selection"] if x["eligible"]}
    public = lines(ROOT / "urls.jsonl")
    permitted = {k for k, d in m.docs.items() if d["http"] == 200 and d["sha256"]}
    need(set(allow) == set(m.docs), "verification coverage")
    need(
        len(public) == len(permitted) and permitted == {r["source_id"] for r in public},
        "url union",
    )
    for item in public:
        key = item["source_id"]
        doc = m.docs[key]
        if "context_review" in doc:
            need(js(ROOT / "context-review.json")[doc["sha256"]] == doc["context_review"], "context review")
            need(item["context_sufficient"] == doc["context_review"]["sufficient"], "context decision")
        need("u-" + sha(item["url"])[:20] == key, "source id")
        need(doc["url"] == item["url"] == clean(item["url"]), "url")
        need(item["origins"] == allow[key]["origins"], "url origin")
        need(item["version"] == doc["sha256"] and item["final"] == doc["final"], "url version")
        need(all(z in m.get for z in doc["trace"]), "download trace")
        if doc["sha256"]:
            last = m.get[doc["trace"][-1]]
            need(
                item["bytes"] == last["bytes"] and item["retrieved_at"] == last["ended"],
                "version provenance",
            )
            need(
                last["sha256"] == doc["sha256"]
                and last["url"] == doc["final"]
                and last["bytes"] == doc["bytes"],
                "body",
            )
    for x in lines(ROOT / "late-links.jsonl"):
        need(x["source_id"] == "u-" + sha(x["url"])[:20], "late URL id")
        for o in x["origins"]:
            ops = m.find("operation", o["run_id"], o["run_id"].split("-")[-1])
            op = next(y for y in ops if y["operation_id"] == o["operation_id"])
            result = op["results"][o["position"] - 1]["link"]
            need(
                o["position"] > C["K"] and result["eligible"] and result["id"] == x["source_id"], "late URL"
            )
    batch = m.by["batch"][0]
    need(len(m.get) == batch["get_count"] <= C["fetch_requests"], "request cap")
    need(len({v["url"] for v in m.get.values()}) == len(m.get), "repeated GET")
    need(sum(x["bytes"] for x in m.get.values()) == batch["bytes"] <= C["fetch_total"], "byte cap")
    need(all(x["bytes"] <= C["fetch_bytes"] for x in m.get.values()), "body cap")
    need(m.by["environment"][0]["check_tool_at"] <= min(x["started"] for x in m.docs.values()), "order")
    for p, text in report.build().items():
        need(read(p) == text, "recalculation " + p.name)
    total = m.summary()["actual"]
    need(total["tasks"] == sum(t["status"] != "skipped" for t in tasks), "duplicate billing")
    need(total["tokens_known"] == sum(t["tokens"] or 0 for t in tasks), "tokens total")
    need(checksums() == read(HASHES), "manifest")
    print(
        "OK",
        len(records),
        "receipts,",
        len(m.cases),
        "rows,",
        len(m.docs),
        "sources,",
        total["tasks"],
        "processes,",
        total["tokens_known"],
        "observed tokens",
    )


if __name__ == "__main__":
    audit()
