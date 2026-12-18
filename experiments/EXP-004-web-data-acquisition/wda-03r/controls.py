"""Acceptance probes run only on immutable reads or disposable copies."""

from copy import deepcopy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from judge import assess
from local import ROOT, check, encode, load, name, save, sha, identity
from reader import query, fetch, export, validate, context, rows
from reopen import audit

A = Path("results/A")
O = Path("results/open0")
C = Path("results/C1")


def address(root, doc, engine):
    return next(
        k
        for k, v in load(root / "catalog.json").items()
        if v["id"] == doc and v["engine"] == engine
    )


def minimal(root, key, dest):
    e = load(root / "catalog.json")[key]
    for ref in (e["record"], "objects/" + key.split("/")[1]):
        (dest / ref).parent.mkdir(exist_ok=True)
        shutil.copy(root / ref, dest / ref)
    save(dest / "catalog.json", {key: e})


def isolation():
    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp)
        for n in ("local.py", "source.py", "reader.py", "isolate.py"):
            shutil.copy(ROOT / n, base / n)
        selected = {}
        for root, doc, engine in [
            (A, "table", "rust"),
            (A, "table", "lxml"),
            (A, "dom", "lxml"),
            (A, "update", "lxml"),
            (O, "O1-digital", "plain"),
            (C, "C03-html", "lxml"),
            (C, "C02-mixed", "select"),
            (C, "C01-scan", "all"),
        ]:
            key = address(root, doc, engine)
            minimal(root, key, base)
            selected.update(load(base / "catalog.json"))
        save(base / "catalog.json", selected)
        observations = []
        for fake in (False, True):
            if fake:
                save(base / "gold/blind.json", dict(accepted=[[1, 99]], answer="999"))
                save(base / "freeze.json", dict(gold="unreachable"))
            p = subprocess.run(
                [sys.executable, "-I", "-S", "-B", "isolate.py"],
                cwd=base,
                check=True,
                stdout=-1,
            )
            res = json.loads(p.stdout)
            out = res.pop("results")
            check(not res["denied"], "forbidden_reads " + str(res["denied"]))
            check(all("accepted" not in x and "split" not in x for x in out), "leak")
            observations.append(
                dict(fake=fake, count=len(out), sha256=sha(encode(out)), **res)
            )
        check(observations[0]["sha256"] == observations[1]["sha256"], "gold_dependency")
        return observations


def controls():
    ok = {}

    def record(label, value):
        check(label not in ok, label)
        ok[label] = value

    def deny(label, reason, f, *args, **kw):
        try:
            f(*args, **kw)
        except ValueError as e:
            check(str(e) == reason, label + " -> " + str(e))
        else:
            raise ValueError("accepted " + label)
        record(label, reason)

    def q(root, key, op="row", **options):
        return query(root, dict(address=key, op=op, **options))

    # The old strict query still rejects the integration address. New API levels are explicit.
    old = load("checks/before.json")
    for engine in ("lxml", "rust"):
        table = address(A, "table", engine)
        ptr = table + "#row-1-2"
        check(q(A, table, "list", table=1)["rows"] == [ptr], "enumeration")
        previous = q(A, ptr)
        newer = q(A, address(A, "update", engine) + "#row-1-2")

        def cells(v):
            return [b["text"] for b in v["blocks"] if b["kind"] == "cell"]

        check(
            cells(previous) == old["R2"]["cells"]
            and cells(newer) == ["DMU 50", "4", "2023"],
            "DMU",
        )
        check(q(A, ptr) == previous, "old_address")
        check(
            previous["level"]
            == ("source_verified" if engine == "lxml" else "representation_only"),
            "level",
        )
        deny(
            "R2_oracle_" + engine,
            "insufficient_verification",
            q,
            A,
            ptr,
            minimum="oracle_verified",
        )
        if engine == "rust":
            deny(
                "R2_stronger",
                "insufficient_verification",
                q,
                A,
                ptr,
                minimum="source_verified",
            )
        record(
            "R2_" + engine,
            dict(
                previous=ptr,
                current=newer["address"],
                cells=cells(previous),
                level=previous["level"],
            ),
        )
    dom = address(A, "dom", "lxml")
    missing = q(A, q(A, dom, "list", table=1)["rows"][0])
    check(
        missing["incomplete"]
        and missing["losses"] == ["missing_header"]
        and missing["level"] == "unverified",
        "missing_header",
    )
    deny(
        "R2_no_header",
        "insufficient_verification",
        q,
        A,
        missing["address"],
        minimum="representation_only",
    )

    # Verify both rows of the old scorer counterexample, independently of the old reader.
    obj = subprocess.run(
        [sys.executable, "-B", "-S", "before.py", "--counterfactual"],
        check=True,
        stdout=-1,
    )
    counterfactual, labels = json.loads(obj.stdout)
    for y in (3, 4):
        view = dict(blocks=context(counterfactual, 1, y), incomplete=False)
        check(assess(labels, 1, y, view) is None, "counterfactual")
        record("R3_B1_" + str(y), len(view["blocks"]))
    # Same row with one neighbour changed, through actual parsers and stored originals.
    for kind, engine in (("html", "lxml"), ("html", "rust"), ("digital", "plain")):
        key = address(O, "O1-" + kind, engine)
        other = address(O, "O1-change-" + kind, engine)
        a, b = [[q(O, k + f"#row-1-{y}") for y in (2, 3, 4)] for k in (key, other)]
        check(
            a[0]["blocks"] == b[0]["blocks"] and cells(a[1]) != cells(b[1]), "neighbour"
        )
        check(
            all(len(x["blocks"]) == 6 and len(cells(x)) == 3 for x in a + b), "only_row"
        )
        check(
            [cells(x) for x in a]
            == [[f"Тип-1{i}", str(i), str(i + 3)] for i in range(3)],
            "open_values",
        )
        record(
            "R3_" + engine,
            dict(
                address=a[0]["address"],
                unchanged=sha(encode(a[0]["blocks"])),
                neighbour=cells(b[1]),
            ),
        )
        for n in (10, 100) if kind == "html" else ():
            k = address(O, f"stress{n}-html", engine)
            cursor = None
            handles = []
            while True:
                result = q(
                    O, k, "list", table=1, limit=7, byte_limit=1150, cursor=cursor
                )
                check(
                    len(encode(result)) <= 1150 and 0 < len(result["rows"]) <= 7,
                    "pagination",
                )
                handles += result["rows"]
                if not result["more"]:
                    break
                cursor = result["cursor"]
            check(handles == [k + f"#row-1-{j + 2}" for j in range(n)], "row_sequence")
            for j in (0, n // 2, n - 1):
                check(cells(q(O, handles[j]))[1] == str(j), "stress")
            record(
                f"stress_{engine}_{n}",
                dict(count=len(handles), sha256=sha(encode(handles))),
            )
    deny("bytes", "byte_limit", q, O, key, "list", table=1, byte_limit=4)
    deny("row_limit", "row_limit", q, O, key, "list", table=1, limit=0)
    start = q(O, key, "list", table=1, limit=1)
    cursor = start["cursor"]
    for label, new, t in (("table", key, 2), ("version", other, 1)):
        deny(
            "cursor_" + label,
            "invalid_cursor",
            q,
            O,
            new,
            "list",
            table=t,
            cursor=cursor,
        )
    source = address(O, "O1-html", "rust")
    cursor2 = q(O, source, "list", table=1, limit=1)["cursor"]
    deny(
        "cursor_representation",
        "invalid_cursor",
        q,
        O,
        address(O, "O1-html", "lxml"),
        "list",
        table=1,
        cursor=cursor2,
    )
    with tempfile.TemporaryDirectory() as temp:
        dest = Path(temp)
        minimal(O, key, dest)
        save(dest / "revoked.local.json", [key.split("/")[1]])
        for label, op, ref, params in [
            ("tables", "tables", key, {}),
            ("list", "list", key, {"table": 1}),
            ("cursor", "list", key, dict(table=1, cursor=cursor)),
            ("row", "row", start["rows"][0], {}),
            ("block", "block", key + "#b1", {}),
        ]:
            deny("revoked_" + label, "access_revoked", q, dest, ref, op, **params)
        deny("revoked_export", "access_revoked", lambda: list(export(dest)))
        save(dest / "revoked.local.json", [])
        orig = dest / "objects" / key.split("/")[1]
        buf = orig.read_bytes()
        orig.write_bytes(buf + b".")
        deny("corrupt_original", "original_hash", q, dest, key, "tables")
        orig.write_bytes(buf)
        rec = dest / load(dest / "catalog.json")[key]["record"]
        rec.write_bytes(rec.read_bytes() + b".")
        deny("corrupt_record", "record_hash", q, dest, key, "tables")

    gold = load("closed/gold.json")
    for kind, engine in (
        ("html", "rust"),
        ("digital", "plain"),
        ("scan", "all"),
        ("mixed", "select"),
    ):
        k = address(C, "C01-" + kind, engine)
        g = gold["C01-" + kind]
        r, e, proof = fetch(C, k)
        v = q(C, k + "#row-1-3")
        original = (C / r["original"]["ref"]).read_bytes()
        check(v["level"] == "representation_only", "no_promotion")
        deny(
            "require_source_" + kind,
            "insufficient_verification",
            q,
            C,
            v["address"],
            minimum="source_verified",
        )
        a = deepcopy(r)
        a["version_id"] = "a" * 64
        deny("version_" + kind, "version", validate, a, original)
        a = deepcopy(r)
        a["representation"]["sha256"] = "a" * 64
        deny("text_hash_" + kind, "text_hash", validate, a, original)
        a = deepcopy(r)
        a["blocks"][0]["range"][0] += 1
        deny("utf8_" + kind, "utf8_boundary", validate, a, original)
        a = deepcopy(r)
        next(x for x in a["blocks"] if x.get("pos") == [1, 3, 1])["text"] += "X"
        deny("own_cell_" + kind, "quote", validate, a, original)
        a = deepcopy(r)
        token = next(x["id"] for x in a["blocks"] if x.get("pos") == [2, 1, 1])
        next(x for x in a["blocks"] if x.get("pos") == [1, 3, 1])["headers"] = [token]
        deny("foreign_table_" + kind, "foreign_table", validate, a, original)
        if kind != "html":
            a = deepcopy(r)
            a["blocks"][0]["page"] = 3
            deny("page_" + kind, "page", validate, a, original)
            a = deepcopy(r)
            a["blocks"][0]["box"][0] = -2
            deny("area_" + kind, "area", validate, a, original)
            a = deepcopy(r)
            a["blocks"][0]["box"][0] += 0.2
            deny("shift_" + kind, "representation", validate, a, original)
        if kind in ("html", "digital"):
            check(assess(g, 1, 3, v) is None, "positive")
            audit(g, r, v)
            for rel in ("headers", "units", "years"):
                mutated = deepcopy(v)
                cell = next(b for b in mutated["blocks"] if b["pos"] == [1, 3, 2])
                cell[rel].pop()
                check(assess(g, 1, 3, mutated) == rel + "_relation", "binding")
                alt = deepcopy(r)
                alt["blocks"][int(cell["id"][1:]) - 1] = cell
                alt["representation"]["id"] = identity(alt)
                mutated["address"] = name(alt) + "#row-1-3"
                deny(
                    "obligation_" + rel + "_" + kind,
                    "reopen_" + rel,
                    audit,
                    g,
                    alt,
                    mutated,
                )
            mixed = deepcopy(v)
            other = q(C, k + "#row-1-4")
            mixed["blocks"][-1] = other["blocks"][-1]
            check(assess(g, 1, 3, mixed) == "incomplete_context", "other_row")
            deny("foreign_row_" + kind, "reopen_position", audit, g, r, mixed)
            count = 0
            for sheet in ["C02", "C03", "C06", "C08"]:
                doc = sheet + "-" + kind
                ref = address(C, doc, engine)
                for t, y in gold[doc]["rows"]:
                    check(
                        assess(gold[doc], t, y, q(C, ref + f"#row-{t}-{y}")) is None,
                        "local_note_or_span",
                    )
                    count += 1
            record("span_notes_" + kind, count)
        else:
            for t, y in rows(r):
                view = q(C, k + f"#row-{t}-{y}")
                if t == 2:
                    check(
                        "ocr_unverified" in view["losses"]
                        and all("box" in b and b["page"] == 2 for b in view["blocks"]),
                        "ocr_place",
                    )
        values = q(C, k, "tables")
        check(len(values["tables"]) == 2, "tables")
        if kind != "scan":
            check(len(values["links"]) == (1 if kind == "mixed" else 2), "links")
            check(
                q(C, values["links"][0], "link")["block"]["text"] == "Справка",
                "link_read",
            )
        record(
            "format_" + kind,
            dict(address=v["address"], level=v["level"], losses=v["losses"]),
        )
    return ok


if __name__ == "__main__":
    tests = controls()
    iso = isolation()
    if "--write" in sys.argv:
        save("checks/controls.json", tests)
        save("checks/isolated.json", iso)
    else:
        check(load("checks/controls.json") == tests, "controls")
        saved = load("checks/isolated.json")
        check([x["sha256"] for x in iso] == [x["sha256"] for x in saved], "isolation")
    print(len(tests), "controls,", iso[0]["count"], "isolated candidates")
