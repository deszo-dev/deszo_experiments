"""Publish anonymized document decisions and physical operations only after the blind assessment."""

from core import LOCAL, ROOT, js, jsonl, read, require, rows, sha, write


def export():
    raw = rows(LOCAL / "documents.jsonl")
    book = js(LOCAL / "ledger.json")
    review = js(ROOT / "review.json")
    inp = rows(LOCAL / "blind.jsonl")
    require([d["source_id"] for d in raw] == [t["source_id"] for t in inp], "incomplete verification")
    require(sha(read(LOCAL / "blind.jsonl")) == read(ROOT / "blind.sha256").split()[0], "work list")
    decisions = []
    costs = []
    for op in book.pop("ops").values():
        if op.get("url"):
            op["url_sha256"] = sha(op.pop("url"))
        costs.append(op)
    budget = dict(kind="batch", **book)
    for item in raw:
        u = item.pop("url")
        item["input_sha"] = sha(u)
        item["final_sha"] = sha(item["final"]) if item.get("final") else None
        # Only publish in-scope, accessed URLs on the curated public issuer list.
        if item["http"] == 200 and item["sha256"]:
            item["url"] = u
        else:
            item["final"] = None
        sid = item["source_id"]
        item["decisions"] = {}
        for c in item["requirements"]:
            base = item["preliminary"].get(c, {"state": "unknown", "reason": item["status"]})
            if base["state"] == "review":
                rec = review[c + ":" + sid]
                require(rec["state"] in ["yes", "no", "unknown"] and rec["basis"], "decision")
                if rec["state"] == "yes":
                    require(
                        base["all_terms"] and base["language"] and item["view"] and item["status"] == "ok",
                        "false credit",
                    )
                    require(rec["block"] in {b[0] for b in item["view"]["blocks"]}, "no context block")
                decision = rec
            elif item["status"] == "other_mime":
                decision = {"state": "no", "reason": "wrong_format"}
            else:
                decision = base
            item["decisions"][c] = decision
        decisions.append(item)
    # Keep the test conservative if a mirror or redirect crosses groups.
    dev = {
        d[f]
        for d in decisions
        if any(c.startswith("A") for c in d["requirements"])
        for f in ("input_sha", "final_sha", "sha256")
        if d[f]
    }
    for d in decisions:
        if dev.intersection(d[k] for k in ("input_sha", "final_sha", "sha256") if d[k]):
            for c in d["requirements"]:
                if c.startswith("T"):
                    d["decisions"][c] = dict(state="unknown", reason="split_collision")
    write(ROOT / "documents.jsonl", jsonl(decisions))
    write(ROOT / "operations.jsonl", jsonl(costs + [budget]))
    print("documents", len(decisions), "GETs", book["requests"], "disk", book["total_storage"])


if __name__ == "__main__":
    export()
