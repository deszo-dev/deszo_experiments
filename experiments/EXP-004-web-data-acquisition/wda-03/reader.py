"""Read a single version without loading any of the candidate libraries."""

import json
import sys

from common import ROOT, check, encode, load, seal, sha
from handoff import normalize, reverse


def deny(event, args):
    if event.startswith("socket.") or event in ("subprocess.Popen", "os.system"):
        raise PermissionError("offline")


sys.addaudithook(deny)


def name(r):
    return "/".join((r["document_id"], r["version_id"], r["representation"]["id"]))


def validate(m, r):
    check(r["schema"] == "document-handoff/0.1.0", "schema")
    check(
        r["document_id"] == m["document_id"] and r["version_id"] == m["sha256"],
        "version",
    )
    check(r["source"] == m["source"], "provenance")
    src = r["original"]
    check(all(src[k] == m[k] for k in ["sha256", "bytes", "kind", "ref"]), "original")
    path = (ROOT / src["ref"]).resolve()
    check(
        path.is_relative_to(ROOT / "corpus")
        or path.is_relative_to(ROOT.parent / "wda-01"),
        "root",
    )
    check(
        seal(path.read_bytes()) == dict(bytes=m["bytes"], sha256=m["sha256"]),
        "original_hash",
    )
    rep = r["representation"]
    blob = rep["text"].encode()
    check(sha(blob) == rep["sha256"] and len(blob) == rep["byte_length"], "text_hash")
    check(
        rep["encoding"] == "utf-8" and rep["status"] in ("complete", "partial"),
        "format",
    )
    check(
        not rep["truncated"] and (rep["status"] == "partial") == bool(rep["losses"]),
        "losses",
    )
    ns = r["normalized"]
    check(normalize(rep["text"]) == ns, "normalization")
    check(reverse(ns, len(ns["text"].encode())) == len(blob), "reverse")
    for a, b, _ in ns["patches"]:
        check(
            normalize(blob[reverse(ns, a) : reverse(ns, b)].decode())["text"]
            == ns["text"].encode()[a:b].decode(),
            "map",
        )
    blocks = r["blocks"]
    seen = set()
    offset = 0
    byid = {b["id"]: b for b in blocks}
    check(len(byid) == len(blocks), "duplicate_block")
    for i, b in enumerate(blocks):
        x, y = b["range"]
        check(0 <= x <= y <= len(blob), "range")
        try:
            blob[:x].decode()
            text = blob[x:y].decode()
        except UnicodeDecodeError as exc:
            raise ValueError("utf8_boundary") from exc
        check(text == b["text"], "quote")
        check(x == offset and blob[y : y + 1] == b"\n", "range")
        offset = y + 1
        check(
            b["prev"] == (blocks[i - 1]["id"] if i else None)
            and b["next"] == (blocks[i + 1]["id"] if i + 1 < len(blocks) else None),
            "neighbors",
        )
        if "path" in b:
            check(
                b["path"].startswith("/html[1]/")
                and b["path"] not in seen
                and m["kind"] in ("html", "dom"),
                "path",
            )
            seen.add(b["path"])
        else:
            check(1 <= b["page"] <= len(r["pages"]), "page")
            p = r["pages"][b["page"] - 1]
            l, t, right, bottom = b["box"]
            w, h = p["crop"][2:]
            if p["rotation"] % 180:
                w, h = h, w
            check(
                p["page"] == b["page"]
                and -0.01 <= l < right <= w + 0.01
                and -0.01 <= t < bottom <= h + 0.01,
                "area",
            )
        if b["kind"] == "cell":
            for key in ("headers", "notes", "units", "years"):
                for ref in b[key]:
                    col = byid[ref]
                    check(
                        col["pos"][0] == b["pos"][0]
                        and col["kind"] == ("footnote" if key == "notes" else "header"),
                        "context",
                    )
                    if key in ("units", "years"):
                        check(ref in b["headers"], "context")
    check(offset == len(blob), "coverage")
    expected = sha(
        encode(
            [
                m["sha256"],
                rep["producer"],
                rep["settings"],
                rep["sha256"],
                blocks,
                r["pages"],
            ]
        )
    )
    check(rep["id"] == expected, "representation")
    return True


def context(r, t, row):
    cells = [b for b in r["blocks"] if b["kind"] == "cell" and b["pos"][:2] == [t, row]]
    check(cells, "missing_row")
    check(all(b["headers"] for b in cells), "missing_header")
    ids = {ref for b in cells for ref in [b["id"], *b["headers"], *b["notes"]]}
    return [b for b in r["blocks"] if b["id"] in ids]


def locate(r, quote):
    hits = [b for b in r["blocks"] if b["text"] == quote]
    check(hits, "not_found")
    check(len(hits) == 1, "ambiguous")
    return hits[0]


def revoked_here():
    acl = ROOT / "revoked.local.json"
    return load(acl) if acl.exists() else []


def fetch(key, revoked=()):
    d, v, rep = key.split("/")
    check(v not in revoked and v not in revoked_here(), "access_revoked")
    entry = load(ROOT / "catalog.json").get(key)
    check(entry, "not_available")
    m = load(ROOT / "manifest.json")[entry["id"]]
    check(m["sha256"] == v and m["document_id"] == d, "version")
    path = (ROOT / entry["file"]).resolve()
    check(path.is_relative_to(ROOT / "results"), "invalid_result")
    check(sha(path.read_bytes()) == entry["sha256"], "result_hash")
    result = load(path)[entry["index"]][1]
    r = result["record"]
    if entry.get("projection") == "docling-charspan/1":
        from publication import split_sample

        validate(m, r)
        r = split_sample(m, result)
    check(name(r) == key, "reference")
    validate(m, r)
    return r, entry


def query(address, revoked=()):
    key, _, fragment = address.partition("#")
    r, entry = fetch(key, revoked)
    if fragment.startswith("row-"):
        t, i = map(int, fragment[4:].split("-"))
        blocks = context(r, t, i)
        check([t, i] in entry["accepted"], "not_verified")
        # Do not trust a catalog claim without the independent, frozen reference.
        from score import acceptance

        split = load(ROOT / "manifest.json")[entry["id"]]["split"]
        check(split in ("dev", "blind"), "not_verified")
        source = ROOT / "gold" / (split + ".json")
        check(
            sha(source.read_bytes()) == load(ROOT / "freeze.json")[split], "gold_hash"
        )
        g = load(source)[entry["id"]]
        check(
            [t, i] in g["rows"]
            and g["version"] == r["version_id"]
            and acceptance(r, g, t, i) is None,
            "not_verified",
        )
        return dict(verification="original_and_oracle", address=address, blocks=blocks)
    if fragment:
        hit = next((b for b in r["blocks"] if b["id"] == fragment), None)
        check(hit, "block")
        return dict(verification="representation_only", address=address, block=hit)
    return dict(
        id=entry["id"],
        tables=sorted({b["pos"][0] for b in r["blocks"] if "pos" in b}),
        html_table_paths=r["representation"]["settings"].get("tables", []),
        links=[b for b in r["blocks"] if b["kind"] == "link"],
        losses=r["representation"]["losses"],
        rows=[key + f"#row-{t}-{i}" for t, i in entry["accepted"]],
    )


if __name__ == "__main__":
    denied = revoked_here()
    if len(sys.argv) == 1:
        value = [
            dict(id=e["id"], engine=e["engine"], address=k)
            for k, e in load(ROOT / "catalog.json").items()
            if k.split("/")[1] not in denied
        ]
    else:
        value = query(sys.argv[1], denied)
    sys.stdout.buffer.write(
        (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()
    )
