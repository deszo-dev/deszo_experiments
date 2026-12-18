"""Local stdlib reader. Published records, originals and policy are its only inputs."""

import base64
import json
import re
import sys
import time
from local import Path, check, encode, identity, load, name, resolve, sha
from source import receipt

LEVELS = ["unverified", "representation_only", "source_verified"]


def validate(r, data):
    check(r["schema"] == "document-handoff/0.1.0", "schema")
    m = r["original"]
    check(r["source"]["rights"] == "synthetic_test_only", "access_denied")
    check(m["sha256"] == r["version_id"], "version")
    check(len(data) == m["bytes"] and sha(data) == m["sha256"], "original_hash")
    p = r["representation"]
    pub = p["text"].encode()
    check(
        p["encoding"] == "utf-8"
        and len(pub) == p["byte_length"]
        and sha(pub) == p["sha256"],
        "text_hash",
    )
    check(
        not p["truncated"]
        and p["status"] == ("partial" if p["losses"] else "complete"),
        "status",
    )
    blocks = r["blocks"]
    byid = {b["id"]: b for b in blocks}
    check(len(byid) == len(blocks), "duplicate_block")
    cursor = 0
    paths = set()
    positions = set()
    for i, b in enumerate(blocks, 1):
        check(b["id"] == f"b{i}", "block")
        check(
            b["prev"] == (f"b{i - 1}" if i > 1 else None)
            and b["next"] == (f"b{i + 1}" if i < len(blocks) else None),
            "neighbors",
        )
        start, end = b["range"]
        check(0 <= start <= end <= len(pub), "byte_range")
        try:
            text = pub[start:end].decode()
            if pub[start : start + 1] and pub[start] & 0xC0 == 0x80:
                raise ValueError("utf8_boundary")
        except UnicodeDecodeError as exc:
            raise ValueError("utf8_boundary") from exc
        check(text == b["text"], "quote")
        check(start == cursor and pub[end : end + 1] == b"\n", "byte_range")
        cursor = end + 1
        if m["kind"] in ("html", "dom"):
            path = b["path"]
            check(path.startswith("/html[1]/") and path not in paths, "path")
            paths.add(path)
        else:
            pg = b["page"]
            check(1 <= pg <= len(r["pages"]), "page")
            page = r["pages"][pg - 1]
            x, y, w, h = b["box"]
            width, height = page["crop"][2:]
            if page["rotation"] % 180:
                width, height = height, width
            check(
                page["page"] == pg
                and -0.01 <= x < w <= width + 0.01
                and -0.01 <= y < h <= height + 0.01,
                "area",
            )
        if "pos" in b:
            t, y, x = b["pos"]
            rs, cs = b["span"]
            check(min(t, y, x, rs, cs) > 0 and max(rs, cs) <= 1000, "span")
            check(tuple(b["pos"]) not in positions, "duplicate_position")
            positions.add(tuple(b["pos"]))
        if b["kind"] == "cell":
            for rel in ("headers", "notes", "years", "units"):
                refs = b[rel]
                check(len(set(refs)) == len(refs), "duplicate_relation")
                for ref in refs:
                    a = byid.get(ref)
                    check(
                        a and a["kind"] == ("footnote" if rel == "notes" else "header"),
                        "reference",
                    )
                    table, row, col = a["pos"]
                    check(table == t, "foreign_table")
                    if rel != "notes":
                        check(
                            row < y and x < col + a["span"][1] and col < x + cs,
                            "foreign_header",
                        )
                        check(ref in b["headers"], "missing_header")
    check(cursor == len(pub), "coverage")
    check(identity(r) == p["id"], "representation")


def rows(r):
    return sorted(
        {
            (b["pos"][0], y)
            for b in r["blocks"]
            if b["kind"] == "cell"
            for y in range(b["pos"][1], b["pos"][1] + b["span"][0])
        }
    )


def context(r, t, row):
    cells = [
        b
        for b in r["blocks"]
        if b["kind"] == "cell"
        and b["pos"][0] == t
        and b["pos"][1] <= row < b["pos"][1] + b["span"][0]
    ]
    check(cells, "missing_row")
    refs = {i for b in cells for i in [b["id"], *b["headers"], *b["notes"]]}
    return [b for b in r["blocks"] if b["id"] in refs]


def candidate(r, e, t, row, proof):
    blocks = context(r, t, row)
    losses = set()
    for b in blocks:
        if b["kind"] == "cell":
            if not b["headers"]:
                losses.add("missing_header")
            if b.get("note_error"):
                losses.add(b["note_error"])
        if "page" in b and r["pages"][b["page"] - 1]["ocr"]:
            losses.add("ocr_unverified")
    incomplete = bool(losses - {"ocr_unverified"})
    level = (
        "unverified"
        if incomplete
        else "source_verified"
        if proof["match"]
        else "representation_only"
    )
    return dict(
        id=e["id"],
        engine=e["engine"],
        level=level,
        blocks=blocks,
        losses=sorted(losses),
        incomplete=incomplete,
        source_check=proof,
        address=name(r) + f"#row-{t}-{row}",
    )


def policy(base, key):
    parts = key.split("/")
    check(len(parts) == 3, "address")
    deny = base / "revoked.local.json"
    check(not deny.exists() or parts[1] not in load(deny), "access_revoked")


def fetch(base, key, catalog=None):
    base = Path(base)
    policy(base, key)
    entry = (catalog if catalog is not None else load(base / "catalog.json")).get(key)
    check(entry, "not_available")
    check(entry["rights"] == "synthetic_test_only", "access_denied")
    ref = entry["record"]
    check(ref == "records/" + entry["sha256"] + ".json", "record_path")
    buf = resolve(base, ref).read_bytes()
    check(sha(buf) == entry["sha256"], "record_hash")
    r = json.loads(buf)
    check(name(r) == key, "wrong_version")
    check(r["original"]["ref"] == "objects/" + r["version_id"], "original_path")
    data = resolve(base, r["original"]["ref"]).read_bytes()
    validate(r, data)
    return r, entry, receipt(r, data)


def require(result, minimum):
    check(
        minimum in LEVELS and LEVELS.index(result["level"]) >= LEVELS.index(minimum),
        "insufficient_verification",
    )
    return result


def token(key, table, minimum, at):
    return base64.urlsafe_b64encode(
        encode([at, sha(encode([key, table, minimum, at]))])
    ).decode("ascii")


def query(base, q):
    op = q["op"]
    key, sep, part = q["address"].partition("#")
    minimum = q.get("minimum", "unverified")
    check(minimum in LEVELS, "insufficient_verification")
    n = q.get("limit", 50)
    budget = q.get("byte_limit", 1 << 20)
    check(type(n) == int and 1 <= n <= 1000, "row_limit")
    check(type(budget) == int and 0 < budget <= 8 << 20, "byte_limit")
    r, e, proof = fetch(base, key)
    if op == "row":
        match = re.fullmatch(r"row-(\d+)-(\d+)", part)
        check(match, "row_address")
        out = require(candidate(r, e, *map(int, match.groups()), proof), minimum)
    elif op in ("block", "link"):
        block = next((b for b in r["blocks"] if b["id"] == part), None)
        check(block and (op != "link" or block["kind"] == "link"), "missing_block")
        out = require(
            dict(
                address=q["address"],
                block=block,
                level="representation_only",
                source_check=proof,
            ),
            minimum,
        )
    elif op == "tables":
        check(not sep, "table_address")
        tables = {}
        for b in r["blocks"]:
            if "pos" in b:
                t = b["pos"][0]
                tables[t] = dict(table=t, page=b.get("page"), continuation="unproven")
        out = require(
            dict(
                address=key,
                tables=list(tables.values()),
                links=[key + "#" + b["id"] for b in r["blocks"] if b["kind"] == "link"],
                losses=r["representation"]["losses"],
                level="representation_only",
                source_check=proof,
            ),
            minimum,
        )
    elif op == "list":
        t = q["table"]
        check(
            not sep
            and type(t) == int
            and any(b.get("pos", [0])[0] == t for b in r["blocks"]),
            "table",
        )
        eligible = [
            c["address"]
            for a, y in rows(r)
            if a == t
            if LEVELS.index((c := candidate(r, e, t, y, proof))["level"])
            >= LEVELS.index(minimum)
        ]
        start = 0
        if q.get("cursor") is not None:
            try:
                start = json.loads(base64.urlsafe_b64decode(q["cursor"]))[0]
            except (TypeError, ValueError, KeyError, IndexError) as exc:
                raise ValueError("invalid_cursor") from exc
            check(
                type(start) == int
                and 0 < start < len(eligible)
                and token(key, t, minimum, start) == q["cursor"],
                "invalid_cursor",
            )
        end = min(start + n, len(eligible))
        while True:
            out = dict(
                rows=eligible[start:end],
                more=end < len(eligible),
                cursor=token(key, t, minimum, end) if end < len(eligible) else None,
            )
            if len(encode(out)) <= budget:
                break
            end -= 1
            check(end > start, "byte_limit")
    else:
        raise ValueError("operation")
    check(len(encode(out)) <= budget, "byte_limit")
    return out


def export(base):
    catalog = load(Path(base) / "catalog.json")
    for key in catalog:
        r, e, proof = fetch(base, key, catalog)
        for t, y in rows(r):
            yield candidate(r, e, t, y, proof)


def respond(base, line):
    start = time.perf_counter_ns()
    cpu = time.process_time_ns()
    try:
        out = dict(ok=True, result=query(base, json.loads(line)))
    except (OSError, ValueError, TypeError, KeyError, IndexError) as exc:
        out = dict(
            ok=False,
            error=str(exc)
            if isinstance(exc, ValueError)
            else "invalid_request_or_input",
        )
    size = len(encode(out.get("result"))) if out["ok"] else 0
    return dict(
        out,
        cost=dict(
            wall_us=(time.perf_counter_ns() - start) // 1000,
            cpu_us=(time.process_time_ns() - cpu) // 1000,
            result_bytes=size,
        ),
    )


if __name__ == "__main__":

    def offline(event, args):
        if event.startswith("socket.") or event in ("subprocess.Popen", "os.system"):
            raise PermissionError("offline")

    sys.addaudithook(offline)
    for line in sys.stdin.buffer:
        sys.stdout.buffer.write(encode(respond(sys.argv[1], line)) + b"\n")
        sys.stdout.buffer.flush()
