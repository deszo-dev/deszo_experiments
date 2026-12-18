"""Aggregate registered scores. No candidate or network dependencies."""

import csv
import io
from collections import Counter, defaultdict

from common import FIELDS, ROOT, dump, lines, load, require, sha
from packet import local
from score import evaluate

COUNT = (
    "positives",
    "negatives",
    "correct_refusals",
    "explicit_refusals",
    "silent",
    "wrong_auto",
    "automatic",
    "manual",
    "positives_document",
    "complete_document",
)
COST = ("wall_us", "cpu_us", "input_bytes", "output_bytes", "io_read", "io_write")
DOCS = ("full", "initial", "extend")


def ratio(a, b):
    return round(a / b, 6) if b else None


def quality(rows):
    agg = {k: sum(row[k] for row in rows) for k in COUNT}
    agg.update(
        layouts=len({r["layout"] for r in rows}),
        versions=len(rows),
        audit=all(r["audit"] for r in rows),
        expanded=sum(r["expanded"] for r in rows),
        errors=sum(bool(r["error"]) for r in rows),
        losses=dict(Counter(f["reason"] for r in rows for f in r["failures"])),
    )
    for series in ("A", "B"):
        fields = {}
        for key in (*FIELDS, "observation"):
            a = Counter()
            for row in rows:
                a.update(row["stats"][series][key])
            tp, fp, fn = a["tp"], a["fp"], a["fn"]
            fields[key] = dict(
                tp=tp,
                fp=fp,
                fn=fn,
                n=tp + fn,
                precision=ratio(tp, tp + fp),
                recall=ratio(tp, tp + fn),
            )
        agg[series] = fields
    agg["automatic_rate"] = ratio(agg["automatic"], agg["positives"])
    agg["complete_rate"] = ratio(agg["complete_document"], agg["positives_document"])
    return agg


def costs(records):
    out = {k: sum(r.get(k, 0) for r in records) for k in COST}
    for key in ("job_peak", "temp_peak"):
        out[key] = max((r[key] for r in records), default=0)
    for phase in ("cold", "warm"):
        data = [r for r in records if r["phase"] == phase]
        out[phase] = dict(
            count=len(data),
            wall_us=sum(r["wall_us"] for r in data),
            cpu_us=sum(r["cpu_us"] for r in data),
        )
    out["operations"] = len(records)
    out["denied"] = dict(
        Counter(event for r in records for event in r.get("denied", []))
    )
    out["cost_rub"] = None
    return out


def expense(parser, ops, checks):
    jobs = [r["extract"] for r in ops if r.get("extract")]
    out = dict(parser=costs(parser), extract=costs(jobs), reopen=costs(checks))
    for key in ("wall_us", "cpu_us"):
        out[key] = sum(
            v[key] for name, v in out.items() if name in ("parser", "extract", "reopen")
        )
    for phase in DOCS:
        out[phase] = {
            k: sum(op["costs"][phase][k] for op in ops if op.get("costs"))
            for k in ("wall_us", "cpu_us", "output_bytes")
        }
    return out


def clean(q):
    require(q["positives"] == q["B"]["observation"]["n"], "B_denominator")
    require(
        q["automatic"] + q["manual"] == q["B"]["observation"]["tp"], "automatic_split"
    )
    if q["wrong_auto"] or not q["audit"]:
        return "FAIL"
    if (
        not q["positives"]
        or q["errors"] == q["versions"]
        or not q["A"]["observation"]["n"]
    ):
        return "INCONCLUSIVE"
    passes = all(
        (q["A"][k]["precision"] or 0) >= 0.98 and (q["A"][k]["recall"] or 0) >= 0.95
        for k in FIELDS
    )
    passes &= q["expanded"] == q["versions"] and q["B"]["observation"]["recall"] >= 0.90
    if not passes:
        return "FAIL"
    return "PASS" if q["automatic_rate"] >= 0.90 else "PARTIAL GO"


def read_pass(path, gold, manifest, tpl):
    rows = evaluate(path, gold, manifest, tpl)
    answer = load(path / "answers.json.gz")
    parser = lines(path / "parser.jsonl")
    ops = lines(path / "operations.jsonl")
    checks = {v["index"]: v["cost"] for v in lines(path / "reopen.jsonl")}
    groups = defaultdict(list)
    for r, op, ans in zip(rows, ops, answer, strict=True):
        r["index"] = op["index"]
        r["version"] = op["version"]
        k = r["kind"] + "-" + r["profile"]
        groups[k].append(r)
        if "digital_part" in r:
            part = r["digital_part"]
            for key in ("layout", "audit", "expanded", "error", "version", "index"):
                part[key] = r[key]
            groups["mixed-page1-E00"].append(part)
        if ans:
            for name, value in ans.items():
                require(value["new_get"] == value["new_ocr"] == 0, "reuse")
                require(
                    value["processed_fields"] == 6 * len(value["rows"]), "field_counter"
                )
                require(
                    value["source_passes"]
                    == int(name != "extend" and r["profile"] != "E00"),
                    "adapter_budget",
                )
            require(
                ans["extend"]["reused_selector"] == (r["profile"] != "E00"),
                "selector_reuse",
            )
            require(
                ans["initial"]["binding"]
                == ans["extend"]["binding"]
                == ans["full"]["binding"],
                "C_source",
            )
    report = {}
    layouts = {}
    for key, group in sorted(groups.items()):
        by_layout = defaultdict(list)
        for r in group:
            by_layout[r["layout"]].append(r)
        layouts[key] = {k: quality(v) for k, v in by_layout.items()}
        agg = quality(group)
        chosen = [ops[r["index"]] for r in group]
        replay = [checks[r["index"]] for r in group if r["index"] in checks]
        resources = expense(
            [v for v in parser if v["kind"] == group[0]["kind"]], chosen, replay
        )
        report[key] = dict(results=agg, cost=resources, decision=clean(agg))
    all_costs = expense(parser, ops, list(checks.values()))
    exported = load(path / "export-cost.json")
    all_costs["export"] = exported
    for k in ("wall_us", "cpu_us"):
        all_costs[k] += exported[k]
    return dict(groups=report, layouts=layouts, details=rows, totals=all_costs)


def repeated(first, second):
    require(first["groups"].keys() == second["groups"].keys(), "paired_profiles")
    a = first["details"]
    b = list(reversed(second["details"]))
    cost = {}
    for r, s in zip(a, b, strict=True):
        require(
            (r["id"], r["version"], r["profile"])
            == (s["id"], s["version"], s["profile"]),
            "reverse_order",
        )
    for key in first["groups"]:
        if key == "mixed-page1-E00":
            continue
        group = [(x, y) for x, y in zip(a, b) if x["kind"] + "-" + x["profile"] == key]
        stable = all(
            x["repeat"] == y["repeat"] and x["error"] == y["error"] for x, y in group
        )
        unique = {
            (r["version"], *t["position"])
            for pair in group
            for r in pair
            for t in r["observations"]
            if t["match"]
        }
        complete = {
            r["version"] for pair in group for r in pair if r["complete_document"]
        }
        m, n = [s["groups"][key] for s in (first, second)]
        totals = {k: m["cost"][k] + n["cost"][k] for k in ("wall_us", "cpu_us")}
        for k in ("wall_us", "cpu_us"):
            totals["per_unique_" + k] = ratio(totals[k], len(unique))
            totals["per_version_" + k] = ratio(totals[k], len(complete))
            # The reader reports export once per pass. Show a separate, explicit
            # allocation scenario rather than mislabelling that total per format.
            share = sum(
                part["totals"]["export"][k]
                * len(group)
                / part["totals"]["parser"]["operations"]
                for part in (first, second)
            )
            totals["allocated_export_" + k] = round(share, 3)
            totals["allocated_per_unique_" + k] = ratio(totals[k] + share, len(unique))
            totals["allocated_per_version_" + k] = ratio(
                totals[k] + share, len(complete)
            )
        verdicts = {m["decision"], n["decision"]}
        decision = (
            "FAIL"
            if not stable
            else next(
                v
                for v in ("FAIL", "INCONCLUSIVE", "PARTIAL GO", "PASS")
                if v in verdicts
            )
        )
        kind = group[0][0]["kind"]
        baseline = "mixed-page1-E00" if key == "mixed-E03" else kind + "-E00"
        reference = [s["groups"][baseline] for s in (first, second)]
        cost[key] = dict(
            **totals,
            unique_observations=len(unique),
            unique_versions=len(complete),
            repeatable=stable,
            decision=decision,
            delta_wall_us=totals["wall_us"]
            - sum(item["cost"]["wall_us"] for item in reference),
            delta_tp=[
                arm["results"]["B"]["observation"]["tp"]
                - ref["results"]["B"]["observation"]["tp"]
                for arm, ref in zip((m, n), reference)
            ],
        )
    return cost


def matrix(passes, paired):
    stream = io.StringIO(newline="")
    writer = None
    for number, data in enumerate(passes, 1):
        for key, b in data["groups"].items():
            q = b["results"]
            c = b["cost"]
            line = dict(
                pass_id=number,
                profile=key,
                verdict=b["decision"],
                paired=paired.get(key, {}).get("decision"),
                layouts=q["layouts"],
                versions=q["versions"],
                **{k: q[k] for k in COUNT},
            )
            for group in ("A", "B"):
                for field in (*FIELDS, "observation"):
                    f = q[group][field]
                    for metric in ("tp", "fp", "fn", "n", "precision", "recall"):
                        line[f"{group}_{field}_{metric}"] = f[metric]
            line.update(
                C_equal=q["expanded"],
                all_verified=q["audit"],
                errors=q["errors"],
                cost_wall_us=c["wall_us"],
                cost_cpu_us=c["cpu_us"],
                parse_wall_us=c["parser"]["wall_us"],
                extract_wall_us=c["extract"]["wall_us"],
                initial_us=c["initial"]["wall_us"],
                extend_us=c["extend"]["wall_us"],
                full_us=c["full"]["wall_us"],
                reopen_wall_us=c["reopen"]["wall_us"],
                job_peak=c["extract"]["job_peak"],
                temp_peak=c["extract"]["temp_peak"],
                source_bytes=c["parser"]["input_bytes"],
                response_bytes=c["extract"]["output_bytes"],
                cold_us=c["extract"]["cold"]["wall_us"],
                warm_us=c["extract"]["warm"]["wall_us"],
            )
            if writer is None:
                writer = csv.DictWriter(
                    stream, fieldnames=list(line), lineterminator="\n"
                )
                writer.writeheader()
            writer.writerow({k: v if v is not None else "N/A" for k, v in line.items()})
    return stream.getvalue().encode()


def pack(data):
    # Use a stable timestamp. Bytes of gzip headers depend on the OS, so the
    # offline comparison checks the decompressed canonical JSON or JSON Lines.
    return b"".join(dump(v) + b"\n" for v in data)


def exports(path, scored):
    raw = load(path / "answers.json.gz")
    ops = lines(path / "operations.jsonl")
    rows = []
    refusals = []
    dependencies = []
    examples = []
    known = {
        (r["version"], *entry["position"])
        for r in scored
        if r["profile"] == "E00" and r["audit"]
        for entry in r["observations"]
        if entry["match"]
    }
    for op, v in zip(ops, raw, strict=True):
        key = dict(id=op["id"], profile=op["profile"], version_id=op["version"])
        if not v or not v["full"]["rows"]:
            refusals.append(
                dict(
                    **key,
                    address=op["address"],
                    reason=op["error"] or op["parser_reason"] or "no_field",
                )
            )
            continue
        for row in v["full"]["rows"]:
            if row["decision"] == "abstain":
                refusals.append(
                    dict(
                        **key,
                        address=row["address"],
                        position=row["position"],
                        reason=row["reason"],
                    )
                )
                continue
            rows.append(row)
            identity = (row["version_id"], *row["position"])
            if op["profile"] == "E00" and identity in known:
                known.remove(identity)
                examples.append(
                    dict(
                        row_index=len(rows) - 1,
                        record_sha256=sha(dump(row)),
                        address=row["address"],
                        position=row["position"],
                        level=row["level"],
                        policy="synthetic_test_only",
                        scope="local_manual_review",
                        selection="post_reveal_reference_match",
                        fact_confirmed=False,
                    )
                )
            dependencies.append(
                dict(
                    **key,
                    address=row["address"],
                    position=row["position"],
                    level=row["level"],
                    policy="synthetic_test_only",
                    row_index=len(rows) - 1,
                    blocks={
                        k: [e["block_id"] for e in f["evidence"]]
                        for k, f in row["fields"].items()
                    },
                )
            )
    require(not known, "unlinked_reference")
    return {
        "fields.jsonl.gz": pack(rows),
        "refusals.jsonl": pack(refusals),
        "wda-05.jsonl.gz": pack(dependencies),
        "exp-003.jsonl.gz": pack(examples),
    }


def products():
    tpl = {k: load(ROOT / "templates" / (k + ".json")) for k in ("initial", "both")}
    dev = read_pass(
        ROOT / "dev",
        load(ROOT / "open/gold.json"),
        load(ROOT / "open/manifest.json"),
        tpl,
    )
    gold = load(ROOT / "holdout/gold.json")
    manifest = load(ROOT / "holdout/manifest.json")
    partitions = load(ROOT / "partition.json")["holdout"]
    for k, v in manifest.items():
        data = local(ROOT / "holdout", v["ref"]).read_bytes()
        require(
            sha(data) == v["sha256"] == gold[k]["version"] and len(data) == v["bytes"],
            "closed_source",
        )
    for kind, total in partitions["versions"].items():
        docs = [m for m in gold.values() if m["format"] == kind]
        require(len(docs) == total, "format_versions")
        positions = [g for m in docs for g in m["observations"]]
        require(
            sum(g["reason"] is not None for g in positions)
            == partitions["negatives"][kind],
            "negative_denominator",
        )
        years = Counter(str(g["year"]) for g in positions if g["reason"] is None)
        require(
            years == partitions["years_per_format"]
            and sum(years.values()) == partitions["positives"][kind],
            "positive_denominator",
        )
    passes = [read_pass(ROOT / "sealed" / n, gold, manifest, tpl) for n in ("1", "2")]
    pooled = repeated(*passes)
    csv_bytes = matrix(passes, pooled)
    details = [r.pop("details") for r in passes]
    layouts = [r.pop("layouts") for r in passes]
    results = dict(development=dev["groups"], passes=passes, paired=pooled)
    return {
        "metrics.json": dump(results) + b"\n",
        "by-layout.json.gz": dump(layouts) + b"\n",
        "matches.json.gz": dump(details) + b"\n",
        "../reports/WDA-04.csv": csv_bytes,
        **exports(ROOT / "sealed/1", details[0]),
    }
