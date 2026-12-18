"""Open controls and deterministic receipts. Never runs on the hidden inputs."""

import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from cli import make_request, page
from common import ROOT, dump, lines, load, require, save, sha
from extract import compute
from packet import fetch, store_snapshot
from reopen import reopen


def expect(fn, why):
    try:
        fn()
    except ValueError as exc:
        require(str(exc) == why, f"expected {why}, got {exc}")
        return why
    raise ValueError("accepted " + why)


def example(label):
    store = ROOT / ("dev" if label.startswith("O") else "controls/views")
    return fetch(
        store,
        next(key for key in load(store / "index.json") if key.startswith(label + "/")),
    )


def probes():
    t = load(ROOT / "templates/both.json")
    h = example("O1-html")
    html = compute(h, "E00", t)["rows"]
    pdf = example("O1-digital")
    digital = compute(pdf, "E00", t)["rows"]
    note = example("note")
    notes = compute(note, "E00", t)["rows"]
    controls = {}

    def reject(name, packet, row, mutate, reason):
        p = copy.deepcopy(packet)
        row = copy.deepcopy(row)
        mutate(p, row)
        controls[name] = expect(lambda: reopen(p, [row], t), reason)

    def q(r):
        return r["fields"]["quantity"]

    a, b = html[:2]
    require(
        q(a)["value"] == q(b)["value"] == 11
        and a["position"] == [1, 3, 2]
        and b["position"] == [1, 3, 3],
        "equal",
    )
    reject(
        "neighbor",
        h,
        b,
        lambda p, r: q(r)["evidence"][0].update(q(a)["evidence"][0]),
        "quantity_position",
    )
    reject(
        "source_hash",
        h,
        b,
        lambda p, r: p["record"]["original"].update(sha256="0" * 64),
        "original_hash",
    )
    reject(
        "proof",
        h,
        b,
        lambda p, r: p["rows"][0]["source_check"].update(receipt="bad"),
        "unproven_source",
    )
    reject(
        "source_check",
        h,
        b,
        lambda p, r: p["rows"][0]["source_check"].update(hash=False),
        "source_hash",
    )
    reject(
        "version",
        h,
        b,
        lambda p, r: q(r)["evidence"][0].update(version_id="0" * 64),
        "version",
    )
    reject("quote", h, b, lambda p, r: q(r)["evidence"][0].update(quote="12"), "quote")
    reject(
        "year", h, b, lambda p, r: r["fields"]["year"].update(value=2023), "year_value"
    )
    reject(
        "utf8",
        h,
        b,
        lambda p, r: r["fields"]["model"]["evidence"][0]["range"].__setitem__(
            0, r["fields"]["model"]["evidence"][0]["range"][0] + 1
        ),
        "utf8_boundary",
    )
    reject("rule", h, b, lambda p, r: q(r).update(rule="raw"), "rule")
    reject(
        "dash_zero", h, html[4], lambda p, r: q(r).update(value=0), "quantity_refusal"
    )
    reject(
        "page", pdf, digital[0], lambda p, r: q(r)["evidence"][0].update(page=2), "page"
    )
    reject(
        "footnote",
        note,
        notes[0],
        lambda p, r: r["fields"]["notes"].update(value=["foreign"]),
        "note_value",
    )
    reject(
        "fake_note",
        h,
        b,
        lambda p, r: r["fields"]["notes"].update(
            status="incomplete", value=["foreign"]
        ),
        "notes_status",
    )
    reject("rights", h, b, lambda p, r: p.update(rights="denied"), "access_revoked")
    require(
        notes[0]["fields"]["model"]["value"] == "Профиль-1"
        and notes[0]["fields"]["notes"]["value"]
        and notes[1]["fields"]["notes"]["value"] == [],
        "local_note",
    )
    require(
        q(html[2])["value"] == 0
        and q(html[3])["value"] is None
        and q(html[3])["status"] == "empty",
        "zero",
    )
    ev = q(html[3])["evidence"][0]
    require(ev["range"][0] == ev["range"][1] and not ev["quote"], "empty_anchor")
    for label, reason in (
        ("ambiguous", "ambiguous_year"),
        ("missing", "missing_note"),
        ("unknown", "unknown_unit"),
    ):
        rows = compute(example(label), "E00", t)["rows"]
        require(
            rows
            and all(r["reason"] == reason and r["decision"] == "abstain" for r in rows),
            label,
        )
        controls[label] = reason
    hidden = compute(example("hidden"), "E00", t)["rows"][0]
    require(q(hidden)["value"] == 9 and hidden["decision"] == "candidate", "hidden")
    base = compute(example("unknown"), "E02", t)
    changed = compute(example("mutated"), "E02", t, base)
    require(
        not changed["reused_selector"]
        and changed["rows"][0]["fields"]["unit"]["value"]["scale"] == 1000,
        "invalidate",
    )
    require(compute(example("mutated"), "E02", t, changed)["reused_selector"], "reuse")
    return controls


def cli_test():
    from jsonschema import Draft202012Validator

    p = example("O1-html")
    req = make_request(p["record"], limit=2)
    for schema in (ROOT / "schemas").glob("*.json"):
        Draft202012Validator.check_schema(load(schema))
    validator = Draft202012Validator(load(ROOT / "schemas/response.schema.json"))
    save(ROOT / "example.json", req)
    with tempfile.TemporaryDirectory(dir=ROOT / ".temp") as tmp:
        work = Path(tmp)
        state = work / "state"
        store_snapshot(work, [p])

        def invoke(args, query):
            return subprocess.run(
                [*args, work, state], input=dump(query), stdout=-1, stderr=-1
            )

        py = [sys.executable, "-B", "cli.py"]
        a = invoke(py, req)
        b = invoke([ROOT / ".temp/scrape.exe", sys.executable], req)
        require(
            not a.returncode and a.stdout == b.stdout and not b.returncode, "rust_cli"
        )
        first = json.loads(a.stdout)
        require(first == page(req, work, state), "replay")
        result = first
        rows = []
        while True:
            validator.validate(result)
            rows.extend(result["rows"])
            if not result["next_cursor"]:
                break
            result = page(dict(req, cursor=result["next_cursor"]), work, state)
        require(
            rows == compute(p, "E00", req["schema"]["template"])["rows"]
            and len(rows) == len({tuple(r["position"]) for r in rows}),
            "paging",
        )
        changed = copy.deepcopy(req)
        changed["schema"]["template"]["years"] = [2024]
        expect(lambda: page(changed, work, state), "schema_hash")
        expect(lambda: page(dict(req, cursor="1." + "0" * 64), work, state), "cursor")
        expect(
            lambda: page(dict(req, profile="E02"), work, state), "operation_conflict"
        )
        expect(
            lambda: page(
                dict(req, operation_id="short", limits=dict(req["limits"], bytes=1024)),
                work,
                state,
            ),
            "byte_limit",
        )
        require(
            page(req, work, state) == first and len(list(state.glob("*.json"))) == 1,
            "previous_result",
        )
        save(work / "revoked.local.json", [req["version_id"]])
        for token in [None, first["next_cursor"]]:
            expect(lambda: page(dict(req, cursor=token), work, state), "access_revoked")
        error = invoke(py, req)
        require(
            error.returncode and json.loads(error.stdout)["error"] == "access_revoked",
            "revoke_cli",
        )
        Draft202012Validator(load(ROOT / "schemas/error.schema.json")).validate(
            json.loads(error.stdout)
        )
        return dict(
            stdout=sha(a.stdout),
            rust=sha(b.stdout),
            rows=len(rows),
            pages=len(rows) // 2,
            revocation=["direct", "cursor", "cli"],
            replay=True,
            failed_operation_preserved=True,
        )


def historical():
    p = ROOT / ".temp/regression"
    ops = lines(p / "operations.jsonl")
    ans = load(p / "answers.json.gz")
    require(len(ops) == 140, "regression_inputs")
    log = []
    for op, data in zip(ops, ans, strict=True):
        rows = [] if not data else data["full"]["rows"]
        log.append(
            dict(
                id=op["id"],
                version=op["version"],
                address=op["address"],
                kind=op["kind"],
                reason=op["parser_reason"],
                error=op["error"],
                count=len(rows),
                output=sha(dump(rows)),
                issued=sum(r["decision"] != "abstain" for r in rows),
            )
        )
    records = {r["id"]: r for r in log}
    require(records["B-30f2ac26fc6a6fb6fb0ff759"]["count"] == 0, "manual")
    views = [
        fetch(p, records[k]["address"])
        for k in (
            "table",
            "update",
            "B8-scan",
            "B8-mixed",
            "B-30f2ac26fc6a6fb6fb0ff759",
        )
    ]
    store = ROOT / "checks/history"
    store_snapshot(store, views)
    t = load(ROOT / "templates/both.json")
    versions = []
    for j in (0, 1, 0):
        q = fetch(store, records[("table", "update")[j]]["address"])
        r = compute(q, "E00", t)["rows"]
        reopen(q, r, t)
        require(len(r) == 1 and r[0]["fields"]["model"]["value"] == "DMU 50", "DMU")
        versions.append(r[0]["fields"]["quantity"]["value"])
    require(
        versions == [3, 4, 3]
        and records["table"]["address"] != records["update"]["address"],
        "version",
    )
    test = dict(t, id="historic-2016", years=[2016])
    ocr = []
    for packet in views[2:4]:
        rows = compute(packet, "E00", test)["rows"]
        reopen(packet, rows, test)
        row = next(r for r in rows if r["fields"]["model"]["raw"] == "JIupa-24K")
        require(row["decision"] != "automatic", "unconfirmed")
        ocr.append(row)
    save(
        ROOT / "checks/regression.json",
        dict(
            manifest=sha((ROOT / ".temp/history/manifest.json").read_bytes()),
            operations=log,
            versions=versions,
            ocr=ocr,
            template=test,
        ),
    )
    (ROOT / "checks/regression-operations.jsonl").write_bytes(
        (p / "operations.jsonl").read_bytes()
    )


if __name__ == "__main__":
    save(ROOT / "checks/negative.json", probes())
    save(ROOT / "checks/cli.json", cli_test())
    historical()
    print("Open checks passed")
