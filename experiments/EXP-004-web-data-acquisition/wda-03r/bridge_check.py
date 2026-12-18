"""Join sealed B outputs to the historical operations *after* parser execution."""

from collections import Counter, defaultdict
import time
from urllib.parse import urljoin

from local import ROOT, check, encode, lines, load, save, sha
import reader

BASE = ROOT / "bridge"
GUIDE = "177feb9ee88b864f2f453cf906ddfe36a2b00bbc5958b396de492f2c2371adaf"
REFERENCE = "https://example.invalid/wda-01"


def inspect_pdf(path, address, source, rec):
    """These fixtures contain literal strings at known coordinates (no grid)."""
    docs = {
        "a.pdf": "QZ-720 A",
        "alias.pdf": "QZ-720 A",
        "b.pdf": "QZ-721 A",
        "c.pdf": "QZ-720 B",
    }
    model = docs.get(source["final"].rsplit("/", 1)[1])
    page2 = (
        "User manual | " + model + " | Page 2"
        if model
        else "Notes: synthetic fixture, page two."
    )
    expected = [
        ("Model | Quantity, pcs | Year", 1, 30.484),
        ("DMU 50 | 3 | 2023", 1, 52.484),
        ("Reference", 1, 90.0),
        (page2, 2, 30.484),
    ]
    refs = []
    raw = (path / rec["original"]["ref"]).read_bytes()
    for b, (text, page, top) in zip(rec["blocks"], expected, strict=True):
        uri = address + "#" + b["id"]
        op = "link" if text == "Reference" else "block"
        opened = reader.query(path, dict(op=op, address=uri))
        check(
            opened["block"] == b and opened["level"] == "representation_only",
            "pdf_reopen",
        )
        check(
            b["text"].rstrip() == text
            and b["page"] == page
            and b["text"].encode() in raw
            and b["box"][0] == 28
            and abs(top - b["box"][1]) < 0.01,
            "pdf_fragment",
        )
        if op == "link":
            check(
                b["target"] == REFERENCE
                and b["box"] == [28, 90, 140, 111]
                and REFERENCE.encode() in raw,
                "pdf_link",
            )
        refs.append(uri)
    return dict(
        type="text_with_coordinates", model=model, second_page=page2, fragments=refs
    )


def inspect_table(path, row, origin, engine, kind):
    # URL /version identifies both snapshots. Use the original hash even for DOM.
    updated = sha((ROOT.parent / "wda-01/fixtures/update.dat").read_bytes())
    expected = "4" if origin == updated else "3"
    check(row["address"].endswith("#row-1-2"), "row_key")
    actual = reader.query(path, dict(op="row", address=row["address"]))
    check(actual == row and not row["incomplete"], "row_reopen")
    cells, heads = row["blocks"][3:], row["blocks"][:3]
    check(
        [b["text"] for b in heads] == ["Модель", "Количество, шт.", "Год"]
        and [b["text"] for b in cells] == ["DMU 50", expected, "2023"],
        "dmu_value",
    )
    for i, (cell, h) in enumerate(zip(cells, heads, strict=True), 1):
        check(
            cell["headers"] == [h["id"]]
            and cell["pos"] == [1, 2, i]
            and h["pos"] == [1, 1, i]
            and cell["path"].endswith(f"/tr[2]/td[{i}]")
            and not cell["notes"],
            "dmu_location",
        )
    sufficient = kind == "dom" or engine == "lxml"
    check(
        row["level"] == ("source_verified" if sufficient else "representation_only")
        and row["source_check"]["match"] == sufficient,
        "proof_level",
    )
    return dict(
        type="table", fragment=row["address"], value=int(expected), level=row["level"]
    )


def replay(folder, manifest):
    path = ROOT / "results" / folder
    catalog = load(path / "catalog.json")
    attempts = lines(path / "attempts.jsonl")
    rows = lines(path / "candidates.jsonl")
    check(list(reader.export(path)) == rows, "published_rows")
    by_ref = {row["address"]: row for row in rows}
    check(len(by_ref) == len(rows), "unique_row")
    profiles = load(ROOT / "profiles.json")["engines"]
    expected = {
        (key, engine) for key, m in manifest.items() for engine in profiles[m["kind"]]
    }
    order = [(a["id"], a["engine"]) for a in attempts]
    check(len(order) == len(expected) and set(order) == expected, "attempts")
    observed = defaultdict(dict)
    counts = Counter()
    for a in attempts:
        key, engine = a["id"], a["engine"]
        m = manifest[key]
        check(
            a["version"] == m["sha256"]
            and a["input_bytes"] == m["bytes"]
            and not a["network"]
            and not a["remaining"],
            "worker",
        )
        source = m["source"]
        result = dict(reason=a["reason"], address=a.get("address"))
        observed[key][engine] = result
        if not result["address"]:
            check(
                a["reason"] == "ValueError:mime_mismatch"
                and source["final"].endswith("/mask.pdf")
                and not a["addresses"],
                "mislabelled",
            )
            result.update(type="rejected")
        else:
            rec, e, _ = reader.fetch(path, a["address"], catalog)
            check(
                e["engine"] == engine
                and e["id"] == key
                and rec["source"] == source
                and rec["version_id"] == m["sha256"]
                and rec["original"]["kind"] == m["kind"],
                "identity",
            )
            if m["kind"] == "digital":
                check(not a["addresses"] and a["reason"] == "no_rows", "no_pdf_table")
                result.update(inspect_pdf(path, a["address"], source, rec))
            elif a["addresses"]:
                (uri,) = a["addresses"]
                row = by_ref.pop(uri)
                origin = source.get("parent", m["sha256"])
                result.update(inspect_table(path, row, origin, engine, m["kind"]))
                counts[row["level"]] += 1
            else:
                check(a["reason"] == "no_rows", "no_rows_reason")
                links = []
                for block in rec["blocks"]:
                    if block["kind"] == "link":
                        addr = a["address"] + "#" + block["id"]
                        check(
                            reader.query(path, dict(op="link", address=addr))["block"]
                            == block
                            and block["target"]
                            == urljoin(source["final"], block["href"]),
                            "link_base",
                        )
                        links.append([block["target"], addr])
                result.update(type="context", links=links)
        counts[result["type"]] += 1
    check(not by_ref and len(catalog) == len(order) - counts["rejected"], "publication")
    return observed, order, counts


def join(manifest, rows, prov, outcomes):
    """Derive a trace to each origin, not just to the first URL of a digest."""
    fixtures = ROOT.parent / "wda-01/fixtures"
    useful = {
        sha((fixtures / n).read_bytes()): need
        for n, need in (
            ("table.dat", "old-row"),
            ("update.dat", "new-row"),
            ("sample.pdf", "pdf-row"),
        )
    }
    useful[GUIDE] = "QZ-720 A / User manual / 2"
    cases = Counter()
    paths = []
    traces = {}
    by_id = {h["operation_id"]: h for h in rows}
    for op, h in by_id.items():
        item = prov["origins"][op]
        source = item["original"]
        out = outcomes[source]
        target = useful.get(h["version_id"])
        check(
            target == h["requirement"] and bool(target) == (h["status"] == "accepted"),
            "target",
        )
        if item["dom"]:
            dom = outcomes[item["dom"]]
            for engine, result in out.items():
                check(result["type"] == dom[engine]["type"], "dom_role")
                if h["ready"]:
                    url = urljoin(h["final_url"], h["ready"]["href"])
                    check(
                        url not in dict(result["links"])
                        and url in dict(dom[engine]["links"]),
                        "ready_link",
                    )
                if result["type"] == "table":
                    check(result["value"] == dom[engine]["value"], "dom_values")
        category = h["status"]
        if target:
            if target in ("old-row", "new-row"):
                check(
                    all(
                        o["type"] == "table"
                        and o["value"] == (3 if target == "old-row" else 4)
                        for o in out.values()
                    ),
                    "table_target",
                )
                category = "row"
            else:
                check(
                    out["plain"]["type"] == "text_with_coordinates"
                    and out["plain"]["model"]
                    == ("QZ-720 A" if h["version_id"] == GUIDE else None),
                    "text_target",
                )
                category = "pdf_fragment"
        elif category == "wrong_model":
            category = out["plain"]["model"]
            check(category in ("QZ-721 A", "QZ-720 B"), "negative_model")
        elif category == "invalid_pdf":
            check(out["plain"]["type"] == "rejected", "false_pdf")
        elif category == "cosmetic":
            check(
                all(o["type"] == "table" and o["value"] == 3 for o in out.values()),
                "cosmetic",
            )
        else:
            check(
                category == "context"
                and all(o["type"] == "context" for o in out.values()),
                "context",
            )
        cases[category] += 1
        chain = []
        if h["parent"]:
            parent = h["parent"]["operation_id"]
            ancestor = prov["origins"][parent]
            key = ancestor["dom"] or ancestor["original"]
            check(parent in traces and by_id[parent]["run"] == h["run"], "ancestry")
            chain = traces[parent]
            for result in outcomes[key].values():
                check(
                    any(
                        url.split("#")[0] == h["source_url"]
                        for url, _ in result["links"]
                    ),
                    "parent_link",
                )
        traces[op] = chain + [op]
        paths.append(
            dict(
                op=op,
                run=h["run"],
                via=traces[op],
                context=source,
                dom=item["dom"],
                version=h["version_id"],
                category=category,
            )
        )
    check(
        len(paths) == 322
        and set(useful)
        == {p["version"] for p in paths if p["category"] in ("row", "pdf_fragment")},
        "coverage",
    )
    return paths, cases, useful


def audit(manifest, rows, provenance, write=False):
    seal = load(ROOT / "integration.json")
    blobs = {
        p.relative_to(ROOT).as_posix(): sha(p.read_bytes())
        for phase in ("B1", "B2")
        for p in (ROOT / "results" / phase).rglob("*")
        if p.is_file()
    }
    check(blobs == seal, "integration_seal")
    start = time.perf_counter_ns()
    cpu = time.process_time_ns()
    out, order, counts = replay("B1", manifest)
    other, rev, again = replay("B2", manifest)
    check(order == rev[::-1] and counts == again and out == other, "repeatability")
    paths, cases, useful = join(manifest, rows, provenance, out)
    duration = dict(
        wall_us=(time.perf_counter_ns() - start) // 1000,
        cpu_us=(time.process_time_ns() - cpu) // 1000,
    )
    kinds = Counter(k for role in provenance["roles"].values() for k in role)
    misses = Counter(m["reason"] for m in provenance["unavailable"])
    summary = dict(
        contexts=len(manifest),
        objects=kinds,
        origins=cases,
        attempts_per_pass=len(order),
        per_pass=counts,
        ready=sum(bool(h["ready"]) for h in rows),
        unavailable=misses,
        redirects=sum(len(h["http_chain"]) - 1 for h in rows),
        useful=useful,
    )
    artifacts = {
        "outcomes.json.gz": dict(by_context=out, by_operation=paths),
        "summary.json": summary,
    }
    for filename, data in artifacts.items():
        path = BASE / filename
        if write:
            check(not path.exists(), "already_published")
            save(path, data)
        else:
            check(load(path) == data, "replay " + filename)
    if write:
        save(
            BASE / "check-cost.json",
            dict(duration, summary_sha256=sha(encode(summary))),
        )
    costs = load(BASE / "check-cost.json")
    check(
        costs["summary_sha256"] == sha(encode(summary))
        and costs["wall_us"] > 0
        and costs["cpu_us"] >= 0,
        "cost",
    )
    return summary
