"""Reopen every range from the public handoff in a process without the extractor."""

import json
import re
import sys
from collections import defaultdict

from common import FIELDS, VERSION, dump, offline, require, sha
from packet import ids, validate


def check_evidence(ev, record, blocks):
    require(
        ev["version_id"] == record["version_id"]
        and ev["document_id"] == record["document_id"],
        "version",
    )
    require(
        ev["representation"] == dict(id=record["representation"]["id"]),
        "representation",
    )
    b = blocks.get(ev["block_id"])
    require(b, "foreign_block")
    blob = record["representation"]["text"].encode()
    i, j = ev["range"]
    require(0 <= i <= j <= len(blob), "range")
    try:
        blob[:i].decode()
        quote = blob[i:j].decode()
    except UnicodeError as exc:
        raise ValueError("utf8_boundary") from exc
    require(ev["range"] == b["range"], "range")
    require(quote == ev["quote"] == b["text"], "quote")
    require(ev["pos"] == b["pos"], "position")
    if "path" in b:
        require(b["path"] == ev.get("path"), "path")
    else:
        require(b["page"] == ev.get("page"), "page")
        require(b["box"] == ev.get("box"), "box")
    return b


def folded(s):
    return " ".join(s.casefold().split())


def undecorated(b):
    if b.get("notes"):
        return re.sub(r"\s*(?:\[\d+\]|\*+)\s*$", "", b["text"])
    return b["text"]


def check_row(row, record, src, template):
    require(row["contract"] == VERSION and ids(row) == ids(record), "version")
    require(src["level"] == row["level"], "level")
    blocks = {b["id"]: b for b in src["blocks"]}
    fs = row["fields"]
    require(set(fs) == set(FIELDS), "fields")
    all_links = defaultdict(list)
    for role in FIELDS:
        f = fs[role]
        require(f["level"] == src["level"], "level")
        for ev in f["evidence"]:
            b = check_evidence(ev, record, blocks)
            if role == "quantity":
                require(ev["role"] in FIELDS, "role")
                all_links[ev["role"]].append(b)
            else:
                require(ev["role"] == role, "role")
    for role in FIELDS:
        if (
            role == "quantity"
            or role == "notes"
            and "notes" not in template["required_fields"]
        ):
            continue
        require(
            [e["block_id"] for e in fs[role]["evidence"]]
            == [b["id"] for b in all_links[role]],
            role + "_evidence",
        )
    require(len(all_links["quantity"]) == 1, "quantity_evidence")
    number = all_links["quantity"][0]
    require(
        number["kind"] == "cell" and number["pos"] == row["position"],
        "quantity_position",
    )
    t, n = map(int, row["address"].split("#row-")[1].split("-"))
    require(number["pos"][:2] == [t, n], "row_position")
    required_headers = [
        b
        for b in blocks.values()
        if b["kind"] == "header"
        and b["pos"][0] == t
        and b["pos"][1] < n
        and b["text"]
        and b["pos"][2] < number["pos"][2] + number["span"][1]
        and number["pos"][2] < b["pos"][2] + b["span"][1]
    ]
    required_headers.sort(key=lambda b: b["pos"])
    require(required_headers == all_links["metric_raw"], "header_chain")
    chain = " / ".join(b["text"] for b in required_headers)
    metric = fs["metric_raw"]
    require(metric["raw"] == (chain or None), "metric_raw")
    if metric["status"] == "value":
        require(
            metric["value"] == chain
            and any(
                folded(name) in folded(chain).split(" / ")
                or re.search(r"(?<!\w)" + re.escape(name) + r"(?!\w)", chain, re.I)
                for name in template["metrics"]
            ),
            "metric_value",
        )

    def labelled(cell, names):
        return cell["kind"] == "cell" and any(
            folded(blocks[h]["text"]) in {folded(s) for s in names}
            for h in cell["headers"]
        )

    model = fs["model"]
    if model["status"] == "value":
        require(len(all_links["model"]) == 1, "model_evidence")
        b = all_links["model"][0]
        require(labelled(b, template["model_headers"]), "model_header")
        require(model["raw"] == b["text"] and model["value"] == undecorated(b), "model")
    q = fs["quantity"]
    require(q["raw"] == number["text"], "quantity_raw")
    if q["status"] == "value":
        raw = undecorated(number).strip()
        parts = re.split("[ \u00a0\u202f]", raw)
        require(all(x.isascii() and x.isdecimal() for x in parts), "quantity_format")
        if len(parts) > 1:
            require(
                len(parts[0]) <= 3 and all(len(p) == 3 for p in parts[1:]),
                "quantity_groups",
            )
        require(
            type(q["value"]) is int and q["value"] == int("".join(parts)),
            "quantity_value",
        )
    elif not q["raw"]:
        require(
            q["value"] is None and q["status"] in ("empty", "error"), "empty_quantity"
        )

    for role in ("year", "unit"):
        refs = all_links[role]
        require(
            all(
                b in required_headers or labelled(b, template[role + "_headers"])
                for b in refs
            ),
            role + "_binding",
        )
        fld = fs[role]
        if fld["status"] == "value":
            require(len(refs) == 1 and fld["raw"] in refs[0]["text"], role + "_token")
            if role == "year":
                require(
                    fld["raw"] == str(fld["value"])
                    and fld["value"] in template["years"],
                    "year_value",
                )
            else:
                expect = {folded(k): v for k, v in template["units"].items()}
                require(
                    folded(fld["raw"]) in expect
                    and expect[folded(fld["raw"])] == fld["value"],
                    "unit_value",
                )
                require(
                    not re.search(
                        r"(?:тыс|млн|млрд|трлн)\.?\s*" + re.escape(fld["raw"]),
                        refs[0]["text"],
                        re.I,
                    ),
                    "unit_scale",
                )
        elif fld["raw"] is not None:
            raw = fld["raw"] if isinstance(fld["raw"], list) else [fld["raw"]]
            require(
                len(raw) == len(refs)
                and all(token in b["text"] for token, b in zip(raw, refs)),
                role + "_token",
            )

    markers = []
    for b in [number, *all_links["model"], *all_links["year"], *all_links["unit"]]:
        if b["kind"] == "cell":
            markers.extend(b["notes"])
    expected = list(dict.fromkeys(markers))
    require([b["id"] for b in all_links["notes"]] == expected, "note_binding")
    notes = fs["notes"]
    if "notes" not in template["required_fields"]:
        require(
            notes["status"] == "not_requested" and not notes["evidence"], "note_request"
        )
    elif notes["status"] != "incomplete":
        require(
            notes["raw"] == notes["value"] == [blocks[i]["text"] for i in expected],
            "note_value",
        )
    if row["decision"] != "abstain":
        require(not src["incomplete"] and row["reason"] is None, "incomplete")
        require(
            all(
                fs[k]["status"] == "value"
                or k == "notes"
                and fs[k]["reason"] == "no_note"
                for k in template["required_fields"]
            ),
            "incomplete_fields",
        )
        if row["decision"] == "automatic":
            require(
                src["level"] == "source_verified"
                and src["source_check"]["match"]
                and record["original"]["kind"] in ("html", "dom"),
                "unconfirmed",
            )
    else:
        require(row["reason"], "refusal")
    return sum(len(f["evidence"]) for f in fs.values())


def reopen(packet, rows, template, revoked=()):
    validate(packet, revoked)
    by_address = {r["address"]: r for r in packet["rows"]}
    links = 0
    for row in rows:
        src = by_address.get(row["address"])
        require(src, "row_address")
        links += check_row(row, packet["record"], src, template)
    return dict(rows=len(rows), links=links, sha256=sha(dump(rows)))


if __name__ == "__main__":
    offline()
    if "extract" in sys.modules or "adapters" in sys.modules:
        raise RuntimeError("independence")
    for line in sys.stdin.buffer:
        try:
            receipt = reopen(**json.loads(line))
        except ValueError as exc:
            receipt = dict(error=str(exc))
        sys.stdout.buffer.write(dump(receipt) + b"\n")
        sys.stdout.buffer.flush()
