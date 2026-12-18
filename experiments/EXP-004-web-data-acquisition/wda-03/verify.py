"""Standard-library replay of saved measurements. No candidate, native library or network."""

import csv, io, sys, time
from common import Path, check, encode, sha, seal, load, imports
from reader import name, validate, query, context
from reopen import audit_rows
from publication import split_sample
from score import score, aggregate, passed
from audit_cases import test_cases

REPORT = Path("../reports/WDA-03.csv")


def artifacts(pairs, write):
    for path, buf in pairs:
        p = Path(path)
        if write:
            p.write_bytes(buf)
        else:
            check(p.read_bytes() == buf, "derived " + path)


def as_csv(rows):
    buf = io.StringIO()
    writer = csv.DictWriter(buf, list(rows[0]), lineterminator="\n")
    writer.writeheader()
    for d in rows:
        writer.writerow(
            {
                k: "N/A" if v is None else round(v, 7) if isinstance(v, float) else v
                for k, v in d.items()
            }
        )
    return buf.getvalue().encode()


def check_gold(m, gold):
    freeze = load("freeze.json")
    for k, p in [
        ("manifest", "manifest.json"),
        ("dev", "gold/dev.json"),
        ("blind", "gold/blind.json"),
        ("seed", "gold/seed.bin"),
    ]:
        check(sha(Path(p).read_bytes()) == freeze[k], "freeze " + k)
    for k, v in imports().items():
        check(m[k] == v, "integration")
    check(len(m) == 54 and len(gold) == 48, "count")
    for k, v in m.items():
        check(
            seal(Path(v["ref"]).read_bytes()) == {x: v[x] for x in ("sha256", "bytes")},
            "original",
        )
        if k in gold:
            check(
                k == v["layout"] + "-" + v["kind"]
                and len(gold[k]["rows"]) == 2
                and gold[k]["version"] == v["sha256"],
                "gold",
            )
            check(v["split"] == ("blind" if k[0] == "B" else "dev"), "partition")
    check(
        {v["layout"] for v in m.values() if v["split"] == "blind"}
        == {f"B{i}" for i in range(1, 9)},
        "layouts",
    )


def metrics(m, gold, series):
    catalog = {}
    detail = []
    ops = []
    summary = []
    rows04 = []
    blocks05 = []
    fingerprints = {}
    for kind, engine in series:
        groups = []
        for n in (0, 1, 2):
            file = Path(f"results/{n}-{kind}-{engine}.json.gz")
            bundle = load(file)
            digest = sha(file.read_bytes())
            ids = [
                i
                for i, v in m.items()
                if v["kind"] == kind and v["split"] == ("blind" if n else "dev")
            ]
            if not n:
                ids += [
                    i
                    for i, v in m.items()
                    if v["split"] == "integration"
                    and (
                        (v["kind"] in ("html", "dom") and kind == "html")
                        or (v["kind"] == "pdf" and kind == "digital")
                    )
                ]
            check(
                [log["id"] for log, _ in bundle]
                == ["D1-" + kind] + (ids[::-1] if n == 2 else ids),
                "order " + str(file),
            )
            results = []
            for i, (log, obj) in enumerate(bundle):
                check(
                    all(
                        v == "denied_bind_ipv6_loopback_port_0"
                        for v in log.get("denied_local", [])
                    ),
                    "local denial",
                )
                k = log["id"]
                doc = m[k]
                r = obj.get("record")
                check(
                    log["run"] == n
                    and log["series"] == kind
                    and log["engine"] == engine
                    and log["phase"] == ("warm" if i else "cold"),
                    "trial",
                )
                check(
                    not log["network"]
                    and not log["remaining"]
                    and log["job_peak"] <= 6144 * 1024**2
                    and log["temp_peak"] <= 512 * 1024**2,
                    "budget",
                )
                check(
                    log["wall_us"]
                    <= (300 if engine in ("all", "select") else 120) * 10**6
                    or log["error"] == "timeout",
                    "time",
                )
                check(
                    log["input_bytes"] == doc["bytes"]
                    and log["error"] == obj.get("error"),
                    "log",
                )
                if r:
                    validate(doc, r)
                    check(
                        not log["error"]
                        and log["raw_bytes"] == len(encode(obj["raw"]))
                        and log["record_bytes"] == len(encode(r)),
                        "sizes",
                    )
                    if engine in ("plain", "all", "select"):
                        for p in r["pages"]:
                            check(
                                p["ocr"]
                                == (
                                    engine == "all"
                                    or (engine == "select" and not p["usable_layer"])
                                ),
                                "route",
                            )
                            check(p["dpi"] == (216 if p["ocr"] else None), "dpi")
                else:
                    check(bool(log["error"]), "missing result")
                ops.append(
                    dict(log, version=doc["sha256"], file=str(file.as_posix()), index=i)
                )
                if not i:
                    continue
                if k in gold:
                    measurement = score(r, gold[k])
                    row = dict(log, version=doc["sha256"], **measurement)
                    results.append(row)
                    detail.append(row)
                    fingerprints[engine, k, n] = measurement["fingerprint"]
                else:
                    measurement = dict(accepted=[])
                if r and n < 2:
                    split_sample_pages = k == "sample" and engine == "docling"
                    if split_sample_pages:
                        r = split_sample(doc, obj)
                        validate(doc, r)
                    key = name(r)
                    check(key not in catalog, "duplicate key")
                    catalog[key] = dict(
                        id=k,
                        engine=engine,
                        file=file.as_posix(),
                        index=i,
                        sha256=digest,
                        accepted=measurement["accepted"],
                    )
                    if split_sample_pages:
                        catalog[key]["projection"] = "docling-charspan/1"
                    for t, y in measurement["accepted"]:
                        rows04.append(
                            dict(
                                id=k,
                                split=doc["split"],
                                engine=engine,
                                address=key + f"#row-{t}-{y}",
                                level="original_and_oracle",
                                blocks=context(r, t, y),
                            )
                        )
                    for b in r["blocks"]:
                        blocks05.append(
                            dict(
                                id=k,
                                engine=engine,
                                address=key + "#" + b["id"],
                                kind=b["kind"],
                                range=b["range"],
                                section=b["section"],
                                status=r["representation"]["status"],
                            )
                        )
            d = aggregate(results)
            cold = bundle[0][0]
            d.update(
                cold_us=cold["wall_us"],
                cold_cpu_us=cold["cpu_us"],
                cold_error=cold["error"] or "",
                warm_per_version_us=round(d["wall_us"] / d["versions"])
                if d["versions"]
                else None,
                with_cold_us=round((cold["wall_us"] + d["wall_us"]) / d["versions"])
                if d["versions"]
                else None,
            )
            if n:
                groups.append(d)
        same = all(
            fingerprints[engine, f"B{id}-{kind}", 1]
            == fingerprints[engine, f"B{id}-{kind}", 2]
            for id in range(1, 9)
        )
        verdict = (
            "PASS"
            if same and all(passed(g, engine) for g in groups)
            else "PARTIAL GO"
            if same and min(d["ok"] for d in groups) > 0
            else "FAIL"
        )
        for i, g in enumerate(groups, 1):
            summary.append(
                dict(
                    series=kind,
                    engine=engine,
                    run=i,
                    decision=verdict,
                    repeatable=same,
                    **g,
                )
            )
    for entry in catalog.values():
        key = entry["id"]
        if (
            m[key]["split"] == "blind"
            and fingerprints[entry["engine"], key, 1]
            != fingerprints[entry["engine"], key, 2]
        ):
            entry["accepted"] = []
    rows04 = [
        o
        for o in rows04
        if o["split"] == "dev"
        or next(
            d["repeatable"]
            for d in summary
            if d["series"] == m[o["id"]]["kind"] and d["engine"] == o["engine"]
        )
    ]
    # Compare the same eight versions, never the intersection of successes.
    for d in summary:
        kind = d["series"]
        baseline = {"html": "lxml", "digital": "plain", "scan": "all", "mixed": "all"}[
            kind
        ]

        def costs(engine):
            return {
                r["version"]: r["wall_us"]
                for r in detail
                if r["series"] == kind
                and r["run"] == d["run"]
                and r["engine"] == engine
            }

        own, base = costs(d["engine"]), costs(baseline)
        check(own.keys() == base.keys() and len(base) == 8, "paired versions")
        d.update(
            baseline=baseline,
            delta_wall_us=sum(own.values()) - sum(base.values()),
            faster=sum(own[k] < base[k] for k in own),
            pairs=len(own),
            cpu_per_version_us=round(d["cpu_us"] / d["versions"])
            if d["versions"]
            else None,
            raw_per_version=round(d["raw_bytes"] / d["versions"])
            if d["versions"]
            else None,
            record_per_version=round(d["record_bytes"] / d["versions"])
            if d["versions"]
            else None,
        )
    return catalog, detail, ops, summary, rows04, blocks05


def verify(write):
    m = load("manifest.json")
    gold = {**load("gold/dev.json"), **load("gold/blind.json")}
    check_gold(m, gold)
    plan = load("series.json")
    series = [(k, e) for k, engines in plan.items() for e in engines]
    check(
        {
            ("html", "rust"),
            ("html", "lxml"),
            ("digital", "plain"),
            ("digital", "pdfium"),
        }
        <= set(series),
        "core",
    )
    for kind in ("scan", "mixed"):
        check(set(plan[kind]) == {"plain", "all", "select"}, "ocr plan")
    files = load("sealed.json")
    check(
        set(files) == {p.as_posix() for p in Path("results").glob("*.gz")},
        "sealed scope",
    )
    for p, h in files.items():
        check(sha(Path(p).read_bytes()) == h, "sealed " + p)
    catalog, detail, ops, summary, rows04, blocks05 = metrics(m, gold, series)
    reopened = audit_rows(ops, detail, m, gold)
    for d in summary:
        d["reopened"] = sum(
            all(item[k] == d[k] for k in ("engine", "series", "run"))
            for item in reopened
        )
        check(d["reopened"] == d["ok"], "reopen mismatch")
    events = [
        dict(
            type="version_changed",
            document_id=m["table"]["document_id"],
            previous=m["table"]["sha256"],
            current=m["update"]["sha256"],
            at=m["update"]["source"]["retrieved_at"],
        ),
        dict(
            type="derived_dom",
            document_id=m["root"]["document_id"],
            previous=m["root"]["sha256"],
            current=m["dom"]["sha256"],
            at=m["dom"]["source"]["retrieved_at"],
        ),
    ]
    pairs = [
        ("catalog.json", encode(catalog) + b"\n"),
        (REPORT.as_posix(), as_csv(summary)),
    ]
    for p, ds in [
        ("operations", ops),
        ("reopen", reopened),
        ("metrics", detail),
        ("wda-04", rows04),
        ("wda-05", blocks05),
        ("events", events),
    ]:
        pairs.append((p + ".jsonl", b"".join(encode(row) + b"\n" for row in ds)))
    artifacts(pairs, write)
    start = time.perf_counter_ns()
    for o in rows04:
        q = query(o["address"])
        check(q["blocks"] == o["blocks"] and q["verification"] == o["level"], "reopen")
    elapsed = (time.perf_counter_ns() - start) // 1000
    outcomes = test_cases(catalog, m)
    artifacts([("checks/replay.json", encode(outcomes) + b"\n")], write)
    print(
        len(ops),
        "operations,",
        len(detail),
        "scored,",
        len(catalog),
        "representations,",
        len(rows04),
        "reopened in",
        elapsed,
        "us,",
        len(outcomes),
        "controls",
    )
    for d in summary:
        print(
            d["series"],
            d["engine"],
            d["run"],
            d["decision"],
            d["ok"],
            d["versions"],
            d["h_f1"],
            d["l_f1"],
            round(d["cer"], 4),
            d["warm_per_version_us"],
        )
    if not write:
        import json

        cli = load("checks/cli.json")
        check(len(cli) == 8, "read cost receipts")
        for r in cli:
            response = (
                json.dumps(query(r["address"]), ensure_ascii=False, indent=2) + "\n"
            ).encode()
            check(
                len(response) == r["bytes"] and sha(response) == r["sha256"],
                "CLI reply",
            )
        check(len(load("checks/render.json")) == 48, "visual inspection scope")
        for line in Path("SHA256SUMS").read_text(encoding="utf8").splitlines():
            h, ref = line.split("  ", 1)
            check(sha(Path(ref).read_bytes()) == h, "checksum " + ref)


if __name__ == "__main__":
    verify("--write" in sys.argv)
