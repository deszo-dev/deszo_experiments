"""Only consented handoff records and working reader rows cross into the extractor."""

import base64
from pathlib import Path

from common import dump, load, require, save, sha

LEVELS = ["unverified", "representation_only", "source_verified"]
RIGHTS = "synthetic_test_only"
PROFILES = {
    "html": ["E00", "E01", "E02"],
    "dom": ["E00", "E01", "E02"],
    "digital": ["E00", "E03"],
    "scan": ["E00"],
    "mixed": ["E00", "E03"],
}


def local(root, name):
    root = Path(root).resolve()
    path = (root / name).resolve()
    require(path.is_relative_to(root), "invalid_path")
    return path


def address(record):
    return "/".join(
        [record["document_id"], record["version_id"], record["representation"]["id"]]
    )


def ids(record):
    return dict(
        document_id=record["document_id"],
        version_id=record["version_id"],
        representation={"id": record["representation"]["id"]},
    )


def source(packet):
    return base64.b64decode(packet["source"], validate=True)


def denied(version, store):
    p = Path(store) / "revoked.local.json"
    require(not p.exists() or version not in load(p), "access_revoked")


def validate(packet, revoked=()):
    rec = packet["record"]
    ver = rec["version_id"]
    require(ver not in revoked and packet["rights"] == RIGHTS, "access_revoked")
    require(rec["schema"] == "document-handoff/0.1.0", "contract")
    require(rec["source"]["rights"] == RIGHTS, "access_revoked")
    data = source(packet)
    orig = rec["original"]
    require(
        len(data) == orig["bytes"] and sha(data) == ver == orig["sha256"],
        "original_hash",
    )
    rep = rec["representation"]
    blob = rep["text"].encode("utf-8")
    require(len(blob) == rep["byte_length"] and sha(blob) == rep["sha256"], "text_hash")
    blocks = rec["blocks"]
    require(
        rep["id"]
        == sha(
            dump(
                [
                    ver,
                    rep["producer"],
                    rep["settings"],
                    rep["sha256"],
                    blocks,
                    rec["pages"],
                ]
            )
        ),
        "representation_hash",
    )
    index = {b["id"]: b for b in blocks}
    require(len(index) == len(blocks), "block_id")
    for b in blocks:
        a, z = b["range"]
        require(0 <= a <= z <= len(blob) and blob[a:z].decode() == b["text"], "range")
    seen = set()
    expected_rows = {}
    printed = []
    for b in blocks:
        if "pos" in b and "path" in b:
            printed.append(
                {key: b[key] for key in ("path", "pos", "span", "text", "kind")}
            )
        if b["kind"] == "cell":
            t, r, _ = b["pos"]
            for offset in range(b["span"][0]):
                context = expected_rows.setdefault(f"{t}-{r + offset}", set())
                context.update([b["id"], *b["headers"], *b["notes"]])
    proof_hash = sha(dump(printed))
    for row in packet["rows"]:
        require(
            not {"accepted", "gold", "split", "oracle_verified", "correct"}
            & row.keys(),
            "evaluated_input",
        )
        prefix, sep, fragment = row["address"].partition("#row-")
        require(sep and prefix == address(rec), "candidate_version")
        require(fragment not in seen, "duplicate_row")
        seen.add(fragment)
        t, n = map(int, fragment.split("-"))
        require(row["level"] in LEVELS, "level")
        proof = row["source_check"]
        require(proof["hash"] is True, "source_hash")
        require(
            [b["id"] for b in row["blocks"]]
            == [b["id"] for b in blocks if b["id"] in expected_rows.get(fragment, ())],
            "candidate_context",
        )
        if row["level"] == "source_verified":
            require(
                orig["kind"] in ("html", "dom")
                and proof["match"] is True
                and proof["method"] == "html.parser/1"
                and proof["receipt"] == proof_hash
                and not row["incomplete"],
                "unproven_source",
            )
        for b in row["blocks"]:
            require(index.get(b["id"]) == b, "candidate_mismatch")
            if b["kind"] == "cell":
                tab, r, _ = b["pos"]
                require(tab == t and r <= n < r + b["span"][0], "foreign_row")
    require(seen == set(expected_rows), "candidate_set")
    return index


def assemble(folder, parsed, entry, key, candidates):
    """Resolve only manifests, originals, records and the public candidate list."""
    original = local(folder, entry["ref"]).read_bytes()
    require(
        sha(original) == entry["sha256"] and len(original) == entry["bytes"],
        "input_hash",
    )
    permit = entry.get("rights", entry.get("source", {}).get("rights"))
    require(permit == RIGHTS, "rights")
    desc = load(parsed / "catalog.json")[key]
    path = local(parsed, desc["record"])
    require(sha(path.read_bytes()) == desc["sha256"], "catalog_hash")
    rec = load(path)
    require(address(rec) == key, "catalog_key")
    # Keep the actual row images returned by the pinned reader. No split, labels or target list.
    rows = [row for row in candidates if row["address"].partition("#")[0] == key]
    packet = dict(
        record=rec, rows=rows, rights=permit, source=base64.b64encode(original).decode()
    )
    validate(packet)
    return packet


def store_snapshot(dest, packets):
    catalog = {}
    for packet in packets:
        key = address(packet["record"])
        require(key not in catalog, "duplicate_record")
        digest = sha(dump(packet))
        name = "inputs/" + digest + ".json.gz"
        save(dest / name, packet)
        catalog[key] = dict(file=name, sha256=digest)
    save(dest / "index.json", catalog)
    return catalog


def fetch(store, key):
    version = key.split("/")[1]
    denied(version, store)
    desc = load(Path(store) / "index.json").get(key)
    require(desc, "not_available")
    p = load(local(store, desc["file"]))
    require(sha(dump(p)) == desc["sha256"], "snapshot_hash")
    require(address(p["record"]) == key, "version")
    validate(p)
    return p
