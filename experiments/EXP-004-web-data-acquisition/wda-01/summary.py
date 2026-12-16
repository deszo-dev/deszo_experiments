"""Recompute only from sanitized receipts. No dependency on clients or Python packages."""

from common import *
from collections import Counter
import csv, io

OUT = BASE / "results"
CSV = BASE.parent / "reports/WDA-01.csv"


def readset(phase):
    entries = rows(OUT / (phase + ".jsonl"))
    file = OUT / (phase + "-reopen.jsonl")
    checks = {r["operation_id"]: r for r in rows(file)} if file.exists() else {}
    for r in entries:
        r["check"] = checks.get(r["operation_id"], {})
    return entries


def used(r):
    return r["check"].get("reopened") and r["check"]["structural"] != "shell"


def version(r):
    return (r.get("version") or {}).get("version_id")


def metric(phase, tool, kind, items):
    hops = [h for r in items for h in r["hops"]]
    calls = [h for h in hops if h["error"] != "unavailable"]
    checked = [r for r in items if r["check"].get("reopened")]
    usable = {version(r) for r in items if used(r)}
    fees = 0
    elapsed = round(sum(r["elapsed_ms"] for r in items), 2)
    cpu = round(sum(h["metrics"]["cpu_ms"] for h in hops), 3)
    payload = sum(max(h["staged"]["bytes"], h["read"] or 0) for h in hops)
    peak = max((h["metrics"]["peak_bytes"] or 0 for h in hops), default=0)
    files = sum(r["outcome"] == "ok" for r in items)
    steps = sum(r["outcome"] == "reused" for r in items)
    ended = sum(bool(r["hops"] and r["hops"][-1].get("content")) for r in items)
    started = sum(
        bool(r["hops"] and r["hops"][0]["error"] != "unavailable") for r in items
    )
    return dict(
        phase=phase,
        tool=tool,
        expected=kind,
        planned=len(items),
        allowed=sum(r["allowed"] for r in items),
        started=started,
        complete_http=ended,
        stored_full=files,
        reused=steps,
        reopened=len(checked),
        unique_open=len({version(r) for r in checked}),
        unique_usable=len(usable),
        source_attempts=len(calls),
        api=0,
        fees=fees,
        elapsed_ms=elapsed,
        worker_cpu_ms=cpu,
        worker_peak_bytes=peak,
        body_meter=payload,
        staged_disk=sum(h["stage_disk"] for h in hops),
        ms_per_usable=round(elapsed / len(usable), 2) if usable else None,
        cpu_ms_per_usable=round(cpu / len(usable), 2) if usable else None,
        bytes_per_usable=round(payload / len(usable), 2) if usable else None,
        calls_per_usable=round(len(calls) / len(usable), 3) if usable else None,
        staged_per_usable=round(sum(h["stage_disk"] for h in hops) / len(usable), 2)
        if usable
        else None,
        outcomes=dump(Counter(r["outcome"] for r in items)),
    )


def manifest(items, inputs):
    for r in items:
        x = inputs[r["case_id"]]
        yield dict(
            source_id=x["source_id"],
            sources=x["sources"],
            case_id=r["case_id"],
            url=r["url"],
            final=r["final"],
            retrieved_at=r["at"],
            profile=r["profile"],
            operation_id=r["operation_id"],
            run_id=r["run_id"],
            method="GET",
            tool=r["tool"],
            pass_number=1,
            preselected=r["tool"] == "A",
            status=r["outcome"],
            http=r["hops"][-1]["status"] if r["hops"] else None,
            version_id=version(r),
            expected=x["expected"],
            actual=r["actual"],
            reopened=r["check"].get("reopened", False),
            structural=r["check"].get("structural"),
            previous=x.get("previous"),
            same_as_previous=version(r) == x["previous"]
            if x.get("previous") and version(r)
            else None,
            original_ref=None,
            reason="temporary_removed" if version(r) else "unavailable",
            reuse=False,
        )


def matrix():
    result = []
    for ph, series, tools in [
        ("local", "T1", "ABR"),
        ("render", "T2", "A"),
        ("public", "T3", "ABR"),
        ("public", "T3a", "ABR"),
        ("public", "T3b", "ABR"),
    ]:
        data = readset(ph)
        inp = {r["case_id"]: r for r in rows(BASE / "inputs.jsonl")}
        if series in ("T3a", "T3b"):
            data = [r for r in data if series[-1] in inp[r["case_id"]]["sources"]]
        for tool in tools:
            for kind in ("html", "pdf", "all"):
                s = [
                    r
                    for r in data
                    if r["tool"] == tool and (kind == "all" or r["expected"] == kind)
                ]
                if s:
                    result.append(metric(series, tool, kind, s))
    b = read(OUT / "browser.json")
    rr = {x["operation_id"]: x for x in rows(OUT / "render-reopen.jsonl")}
    for kind, paths, suffix in [
        ("html", ["/root", "/row.js"], ["root"]),
        ("pdf", ["/download"], ["pdf"]),
        ("all", ["/root", "/row.js", "/download"], ["root", "pdf"]),
    ]:
        events = [e for e in b["origin"] if e["path"] in paths]
        n = sum(1 for k in suffix if rr.get("T2-D-" + k, {}).get("reopened"))
        bytes_ = sum(e["sent"]["bytes"] for e in events)
        item = dict(
            phase="T2",
            tool="D",
            expected=kind,
            planned=len(suffix),
            allowed=len(suffix),
            started=sum(e["path"] != "/row.js" for e in events),
            complete_http=sum(e["path"] != "/row.js" for e in events),
            stored_full=sum(k in b["observed"] and "T2-D-" + k in rr for k in suffix),
            reused=0,
            reopened=n,
            unique_open=n,
            unique_usable=n,
            source_attempts=len(events),
            api=0,
            fees=0,
            body_meter=bytes_,
            bytes_per_usable=round(bytes_ / n, 2),
            calls_per_usable=round(len(events) / n, 3),
            outcomes=dump({"ok": n}),
        )
        if kind == "all":
            m = b["metrics"]
            item.update(
                elapsed_ms=m["elapsed_ms"],
                worker_cpu_ms=m["cpu_ms"],
                worker_peak_bytes=m["peak_bytes"],
                staged_disk=b["home_disk"],
                ms_per_usable=round(m["elapsed_ms"] / n, 2),
                cpu_ms_per_usable=round(m["cpu_ms"] / n, 2),
                staged_per_usable=round(b["home_disk"] / n, 2),
            )
        result.append(item)
    for tool, kinds, reason in [
        ("C", ["html", "pdf"], "no_service_or_allowed_origin"),
        ("C-PDF", ["pdf"], "no_service_or_allowed_origin"),
        ("E", ["html", "pdf"], "no_cloud_budget"),
    ]:
        for kind in kinds:
            result.append(
                dict(
                    phase="gate",
                    tool=tool,
                    expected=kind,
                    planned=0,
                    allowed=0,
                    started=0,
                    complete_http=0,
                    stored_full=0,
                    reused=0,
                    reopened=0,
                    unique_open=0,
                    unique_usable=0,
                    source_attempts=0,
                    api=0,
                    fees=0,
                    outcomes=dump({"not_admitted": reason}),
                )
            )
    f = io.StringIO()
    writer = csv.DictWriter(f, fieldnames=list(result[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(result)
    return f.getvalue().encode("utf8")


def handoff():
    refs = {
        r["case_id"]: r
        for r in readset("local") + readset("render")
        if r["run_id"] in ("T1-1-A", "T2-A")
    }
    for code, kind, files in [
        ("table", "html", ["table.dat", "legacy.dat", "update.dat"]),
        ("pdf", "pdf", ["sample.pdf"]),
        ("render", "html", ["root.dat"]),
    ]:
        for file in files:
            row = refs[
                {
                    "table.dat": "table",
                    "update.dat": "changed",
                    "legacy.dat": "legacy",
                    "sample.pdf": "pdf",
                    "root.dat": "root",
                }[file]
            ]
            yield dict(
                document_id=row["version"]["document_id"],
                kind=kind,
                origin="WDA-01",
                rights="synthetic_test_only",
                retrieved_at=row["at"],
                operation_id=row["operation_id"],
                source_url=row["url"],
                version_id=info(FIX / file)["sha256"],
                ref="fixtures/" + file,
                original=info(FIX / file),
                export={
                    "table.dat": "results/html.json",
                    "sample.pdf": "results/pdf.json",
                }.get(file),
                resources=["fixtures/row.dat", "fixtures/sample.pdf"]
                if code == "render"
                else [],
            )


def comparisons():
    t = readset("public")
    for entry in rows(BASE / "inputs.jsonl"):
        members = [r for r in t if r["case_id"] == entry["case_id"]]
        vv = {r["tool"]: version(r) for r in members}
        previous = entry.get("previous")
        yield dict(
            case_id=entry["case_id"],
            expected=entry["expected"],
            source_id=entry["source_id"],
            url=entry["url"],
            memberships=sorted(entry["sources"]),
            operation_ids=[r["operation_id"] for r in members],
            versions=vv,
            same_abr=len(set(vv.values())) == 1 if all(vv.values()) else None,
            previous=previous,
            equal_previous={
                k: (v == previous if v and previous else None) for k, v in vv.items()
            },
            reason=None
            if all(vv.values())
            else sorted({r["outcome"] for r in members if not version(r)})[0],
        )


def costs():
    data = []
    for directory, phase, log in [
        (OUT, "local", "local"),
        (OUT / "v010", "render", "render"),
        (OUT / "v010", "access", "access"),
        (OUT, "render", "render"),
        (OUT, "access", "robots"),
        (OUT, "public", "public"),
    ]:
        cost = read(directory / (phase + "-cost.json"))
        cost["revision"] = "0.1.0" if directory != OUT or phase == "local" else "0.1.1"
        receipts = rows(directory / (log + ".jsonl"))
        workers = [h["metrics"] for r in receipts for h in r["hops"]]
        if phase == "render":
            workers.append(read(directory / "browser.json")["metrics"])
        if phase == "local":
            workers.extend(
                r["metrics"] for r in rows(OUT / "t0.jsonl") if "metrics" in r
            )
        cost["worker_cpu_ms"] = round(sum(m["cpu_ms"] for m in workers), 3)
        cost["reader_cpu_ms"] = (cost["reader"] or {}).get("cpu_ms", 0)
        cost["peak_worker_bytes"] = max(m["peak_bytes"] or 0 for m in workers)
        data.append(cost)
    totals = {
        k: round(sum(r[k] for r in data), 3)
        for k in [
            "source_calls",
            "api_calls",
            "explicit_fees",
            "body_meter",
            "controller_cpu_ms",
            "worker_cpu_ms",
            "reader_cpu_ms",
            "elapsed_ms",
        ]
    }
    return dict(phases=data, totals=totals, build=read(BASE / "build.json"))


def targets():
    inputs = {x["case_id"]: x for x in rows(BASE / "inputs.jsonl")}

    def encode(seq):
        return "".join(dump(v) + "\n" for v in seq).encode()

    return {
        CSV: matrix(),
        OUT / "costs.json": (dump(costs()) + "\n").encode(),
        OUT / "t3-manifest.jsonl": encode(manifest(readset("public"), inputs)),
        OUT / "wda-03.jsonl": encode(handoff()),
        OUT / "t3-compare.jsonl": encode(comparisons()),
    }


if __name__ == "__main__":
    for p, body in targets().items():
        p.write_bytes(body)
