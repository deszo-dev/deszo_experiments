"""One-time integrity checks before expiry of restricted local data."""

from core import (
    CASES,
    LOCAL,
    ROOT,
    clean,
    features,
    js,
    payload,
    read,
    require,
    rows,
    sha,
    valid_url,
    within,
    write,
)
from evaluate import Experiment
from verify import documents, selections


def inputs():
    private = {}
    for s in rows(ROOT / "snapshots.jsonl"):
        c = s["case_id"]
        p = js(LOCAL / "snapshots" / (c + ".json"))
        require(s["snapshot_sha"] == sha(p), "snapshot hash")
        private[c] = p["items"]
        for feature, item, row in zip(features(CASES[c], private[c]), private[c], s["items"], strict=True):
            require(feature.items() <= row.items(), "features")
            if item["permitted"]:
                require(
                    sha(item["original"]) == row["original_sha"] and clean(item["original"]) == item["url"],
                    "URL",
                )
                require(valid_url(item["url"], CASES[c]), "policy")
    for r in rows(ROOT / "choices.jsonl"):
        c = r["case_id"]
        text, _ = payload(CASES[c], private[c], r["depth"], r["strategy"])
        require(sha(text) == r["input_sha"], "input")
        if r["cost"].get("requested"):
            require(len(text.encode()) == r["cost"]["request_bytes"], "prompt length")
    print("All private inputs, scores and prompt hashes verified.")


def copies():
    req, end = selections()
    exp = Experiment()
    documents(exp, req, end)
    tasks = rows(LOCAL / "blind.jsonl")
    require(sha(read(LOCAL / "blind.jsonl")) == read(ROOT / "blind.sha256").split()[0], "work list")
    require([x["source_id"] for x in tasks] == list(exp.docs), "blind order")
    oracle = js(ROOT / "oracle.json")
    for row in tasks:
        doc = exp.docs[row["source_id"]]
        require(
            set(row) == {"url", "requirements", "source_id"} and row["requirements"] == doc["requirements"],
            "blind keys",
        )
        require(sha(row["url"]) == doc["input_sha"], "source")
        for c in row["requirements"]:
            require(
                valid_url(row["url"], CASES[c]) and any(within(row["url"], h) for h in oracle[c][0]), "domain"
            )
    ops = rows(LOCAL / "requests.jsonl")
    require(len(ops) == exp.batch["requests"], "journal")
    for r in ops:
        r["url_sha256"] = sha(r.pop("url"))
        require(r == exp.ops[r["operation_id"]], "physical request")
    bodies = set()
    for d in exp.docs.values():
        if d["parse_id"]:
            for ext, item in [(".bin", d), (".txt", d["view"])]:
                if not item:
                    continue
                p = LOCAL / "bodies" / (d["sha256"] + ext)
                body = p.read_bytes()
                require(len(body) == item["bytes"] and sha(body) == item["sha256"], "copy")
                if ext == ".txt":
                    for _, start, stop in item["blocks"]:
                        body[start:stop].decode("utf-8")
                        require(body[stop] == 12, "separator")
                bodies.add(p)
    require(set((LOCAL / "bodies").iterdir()) == bodies, "unexpected local copy")
    receipt = dict(
        scope_sha=sha(read(ROOT / "scope.jsonl")),
        audit_sha=sha(read(ROOT / "snapshots.jsonl")),
        manifest_sha=sha(read(ROOT / "choices.jsonl")),
        documents_sha=sha(read(ROOT / "documents.jsonl")),
        operations_sha=sha(read(ROOT / "operations.jsonl")),
        blind_sha=sha(read(LOCAL / "blind.jsonl")),
        versions_and_views=len(bodies),
        checked_bytes=sum(f.stat().st_size for f in bodies),
        requests=len(ops),
        inputs=len(exp.pick),
        snapshots=len(exp.search),
    )
    write(ROOT / "audit.json", receipt)
    print("Local copies, blind contract and journal verified.")


if __name__ == "__main__":
    inputs()
    copies()
