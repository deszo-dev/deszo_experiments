"""WDA-05 design probe. Offline, Python 3.11+ with SQLite FTS5, no writes."""
import gzip
import hashlib
import json
import sqlite3
import sys
from collections import Counter
from pathlib import Path

SOURCE = "c3a5398294e34278580f9355d9152abf2c717500"
PROFILE = dict(html="rust", dom="rust", pdf="plain", digital="plain",
               scan="all", mixed="select")


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def probe(root):
    def read(name):
        p = (root / name).resolve()
        check(p.is_relative_to(root), name)
        return p.read_bytes()

    catalog = json.loads(read("catalog.json"))
    manifest = json.loads(read("manifest.json"))
    rows = [json.loads(line) for line in read("wda-05.jsonl").splitlines()]
    index = {item["address"]: item for item in rows}
    check(len(index) == len(rows), "duplicate address")
    represented = {key.split("#")[0] for key in index}
    check(represented <= catalog.keys(), "unresolved address")
    selected = {key: e for key, e in catalog.items()
                if e["engine"] == PROFILE[manifest[e["id"]]["kind"]]}
    check(Counter(e["id"] for e in selected.values()) ==
          Counter(manifest.keys()), "one representation per input")

    con = sqlite3.connect(":memory:")
    con.execute("CREATE VIRTUAL TABLE blocks USING fts5(ref UNINDEXED, body, tokenize='unicode61')")
    con.execute("CREATE VIRTUAL TABLE units USING fts5(ref UNINDEXED, body, tokenize='unicode61')")
    cache, checked, b1 = {}, set(), {}
    for key, e in selected.items():
        file = e["file"]
        if file not in cache:
            data = read(file)
            cache[file] = hashlib.sha256(data).hexdigest(), json.loads(gzip.decompress(data))
        digest, bundle = cache[file]
        check(digest == e["sha256"], file)
        record = bundle[e["index"]][1]["record"]
        rep = record["representation"]
        check("/".join([record["document_id"], record["version_id"], rep["id"]]) == key, key)
        text = rep["text"].encode()
        check(hashlib.sha256(text).hexdigest() == rep["sha256"] and
              len(text) == rep["byte_length"], "representation bytes")
        for block in record["blocks"]:
            addr = key + "#" + block["id"]
            meta = index[addr]
            a, b = meta["range"]
            check(meta["id"] == e["id"] and meta["range"] == block["range"]
                  and 0 <= a <= b <= len(text) and text[a:b].decode() == block["text"],
                  addr)
            checked.add(addr)
            con.execute("INSERT INTO blocks VALUES (?,?)", (addr, block["text"]))
            if e["id"] == "B1-html":
                b1[block["id"]] = block
    check(checked == {addr for addr in index if addr.split("#")[0] in selected}, "coverage")

    # One deliberately chosen example from the already disclosed B1 layout.
    # The model column is identified manually. This is not field extraction.
    line = [b for b in b1.values() if b["kind"] == "cell" and b["pos"][:2] == [1, 3]]
    check(line[0]["text"] == "Блок-70", "fixture")
    headers = list(dict.fromkeys(h for b in line for h in b["headers"]))
    words = [b["text"] for b in line] + [b1[h]["text"] for h in headers]
    con.execute("INSERT INTO units VALUES (?,?)", ("B1-html/1/3", " ".join(words)))
    cases = []
    for number in ("11", "12"):
        query = '"Блок-70" AND "2024" AND "' + number + '"'
        singles = [x[0] for x in con.execute(
            "SELECT ref FROM blocks WHERE blocks MATCH ?", (query,))
            if catalog[x[0].split("#")[0]]["id"] == "B1-html"]
        hits = con.execute("SELECT count(*) FROM units WHERE units MATCH ?", (query,)).fetchone()[0]
        linked = [b["id"] for b in line if b["text"] == number and
                  any(b1[h]["text"] == "2024" for h in b["headers"])]
        cases.append(dict(query=query, blocks=len(singles), row_hits=hits, linked=linked))
    con.close()
    check([(x["blocks"], x["row_hits"], x["linked"]) for x in cases]
          == [(0, 1, ["b11"]), (0, 1, [])], "unexpected result")
    return dict(source=SOURCE, sqlite=sqlite3.sqlite_version,
                catalog=len(catalog), representations_with_blocks=len(represented),
                addresses=len(index), versions=len({x.split("/")[1] for x in index}),
                selected=len(selected), checked_addresses=len(checked),
                status=dict(Counter(index[x]["status"] for x in sorted(checked))),
                cases=cases)


if __name__ == "__main__":
    print(json.dumps(probe(Path(sys.argv[1]).resolve()), ensure_ascii=False, indent=2))
