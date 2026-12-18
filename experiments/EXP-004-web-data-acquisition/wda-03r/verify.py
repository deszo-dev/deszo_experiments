"""Standard library replay of WDA-03R without importing any candidate tool."""

from collections import defaultdict
from pathlib import Path
import subprocess
import sys
from archive import pack
import bridge
import bridge_check
import controls
from deliver import release
from evaluate import score
from local import OLD, ROOT, check, digest, encode, jsonl, lines, load, sha
from reader import query

EXCLUDE = {".temp", ".venv", ".ruff_cache", "__pycache__"}


def checksums():
    files = []

    def collect(folder):
        for p in folder.iterdir():
            if p.name in EXCLUDE:
                continue
            check(not p.is_symlink(), "symlink")
            if p.is_dir():
                collect(p)
            elif p.is_file() and p != Path("SHA256SUMS"):
                files.append(p)

    collect(Path("."))
    files.extend(Path("../reports") / ("WDA-03R." + ext) for ext in ("md", "csv"))
    return "".join(
        f"{digest(p)}  {p.as_posix()}\n"
        for p in sorted(files, key=lambda p: p.as_posix().encode())
    ).encode()


def operations(stage, inputs):
    base = Path("results") / stage
    manifest = load(Path(inputs) / "manifest.json")
    jobs = lines(base / "attempts.jsonl")
    candidates = lines(base / "candidates.jsonl")
    profiles = load("profiles.json")
    expected = defaultdict(list)
    for key, v in manifest.items():
        for engine in profiles["engines"][v["kind"]]:
            expected[v["kind"], engine].append((key, engine))
    order = [pair for group in expected.values() for pair in group]
    check(
        [(j["id"], j["engine"]) for j in jobs]
        == (order[::-1] if stage.endswith("2") else order),
        "input_order",
    )
    check(
        len(jsonl(candidates)) == load(base / "export-cost.json")["output_bytes"],
        "export_size",
    )
    for j in jobs:
        eng = j["engine"]
        v = manifest[j["id"]]
        check(
            set(j["modules"])
            == {
                "common.py",
                "handoff.py",
                "pdf_adapter.py",
                "project.py",
                "web_adapter.py",
            },
            "parser_dependencies",
        )
        check(
            j["kind"] == v["kind"]
            and j["version"] == v["sha256"]
            and j["input_bytes"] == v["bytes"],
            "input_identity",
        )
        check(
            not j["network"]
            and not j["remaining"]
            and all(x == "denied_bind_ipv6_loopback_port_0" for x in j["denied_local"]),
            "unexpected_event",
        )
        check(
            0 < j["job_peak"] <= 6144 * 1024**2
            and 0 <= j["temp_peak"] <= 512 * 1024**2
            and 0 < j["wall_us"] <= (300 if eng in ("all", "select") else 120) * 10**6,
            "job_budget",
        )
        check(
            all(
                isinstance(j[k], int) and j[k] >= 0
                for k in (
                    "cpu_us",
                    "io_read",
                    "io_write",
                    "candidate_bytes",
                    "record_bytes",
                    "raw_bytes",
                )
            ),
            "operation_cost",
        )
        selected = [x for x in candidates if (x["engine"], x["id"]) == (eng, j["id"])]
        check(
            len(jsonl(selected)) == j["candidate_bytes"]
            and [v["address"] for v in selected] == j["addresses"],
            "export_addresses",
        )
        if "address" not in j:
            check(
                not selected
                and j["reason"] == "ValueError:mime_mismatch"
                and stage[0] == "B",
                "parse_error",
            )
            continue
        e = load(base / "catalog.json")[j["address"]]
        check(e["id"] == j["id"] and e["engine"] == eng, "job_target")
        ref = base / e["record"]
        check(
            ref.stat().st_size == j["record_bytes"] and digest(ref) == e["sha256"],
            "record",
        )
        raw = load(base / "raw" / (j["id"] + "-" + eng + ".json.gz"))
        check(len(encode(raw)) == j["raw_bytes"], "raw")
        for page in load(ref)["pages"]:
            ocr = eng == "all" or (eng == "select" and not page["usable_layer"])
            check(
                page["ocr"] == ocr and page["dpi"] == (216 if ocr else None),
                "ocr_route",
            )
        check(j["reason"] == (None if selected else "no_rows"), "reason")
    return len(jobs)


def historical():
    for line in (OLD / "SHA256SUMS").read_text(encoding="utf8").splitlines():
        h, p = line.split("  ", 1)
        check(digest(OLD / p) == h, "legacy " + p)
    check(
        "294 operations, 240 scored, 162 representations, 197 reopened"
        in Path("checks/old-verify.log").read_text(encoding="utf8"),
        "baseline_verify",
    )
    check(
        "Ran 6 tests" in Path("checks/old-tests.log").read_text(encoding="utf8"),
        "baseline_tests",
    )
    subprocess.run([sys.executable, "-B", "-S", "before.py", "--check"], check=True)
    pack("results/A", False)


def probes():
    guard = load("checks/guard.json")
    check(
        [e["outcome"] for e in guard]
        == ["network_denied", "memory_denied", "disk_limit", "timeout"],
        "guard",
    )
    check(not any(e["remaining"] for e in guard), "orphan")
    job = load("checks/transaction.json")
    check(
        job["original"] != job["new"]
        and not job["stop"]["remaining"]
        and job["stop"]["processes"] >= 2,
        "cancel",
    )
    receipts = load("checks/cli.json")
    check(
        len(receipts) == 4 and {v["client"] for v in receipts} == {"rust", "python"},
        "clients",
    )
    for row in receipts:
        reply = query(
            controls.A if row["id"] == "table" else controls.O, row["request"]
        )
        check(
            sha(encode(reply)) == row["result_sha256"]
            and len(encode(reply))
            == row["first"]["result_bytes"]
            == row["warm"]["result_bytes"],
            "cli_quote",
        )
    check(load("checks/controls.json") == controls.controls(), "R2/R3")
    old = load("checks/isolated.json")
    new = controls.isolation()
    for a, b in zip(old, new, strict=True):
        check(
            not a["denied"]
            and not b["denied"]
            and a["sha256"] == b["sha256"]
            and a["count"] == b["count"],
            "isolation",
        )
        check(
            all(
                "gold" not in p and "freeze" not in p and "score" not in p
                for p in a["reads"]
            ),
            "runtime_reads",
        )


def replay():
    sys.addaudithook(bridge.restrict)
    acceptance = load("acceptance.json")
    check(
        digest("candidate.schema.json") == acceptance["schema_sha256"]
        and digest("profiles.json") == acceptance["profiles_sha256"],
        "contract",
    )
    historical()
    probes()
    attempts = sum(
        operations(key, corpus)
        for key, corpus in [
            ("open0", "open"),
            ("C1", "closed"),
            ("C2", "closed"),
            ("B1", "bridge"),
            ("B2", "bridge"),
        ]
    )
    integration = bridge_check.audit(*bridge.prepare())
    check(len(integration["useful"]) == 4, "B")
    a, summaries = score()
    check(
        all(
            v["oracle_verified"] == v["legacy_original_and_oracle"]
            for r in a
            for v in r["rows"]
        ),
        "A",
    )
    for summary in summaries:
        decision = acceptance["formats"][summary["kind"]]
        check(
            summary["decision"] == decision["decision"]
            and summary["ok"] == decision["rows_per_pass"]
            and summary["n"] == decision["total"]
            and not summary["false_source"]
            and summary["repeatable"],
            "C",
        )
    # The actual independent check executes in a clean stdlib process.
    subprocess.run([sys.executable, "-B", "-S", "reopen.py"], check=True)
    reopened = lines("judgements/reopen.jsonl")
    check(
        len(reopened)
        == sum(row["ok"] for row in summaries)
        == acceptance["reopened_C"],
        "reopening",
    )
    check(
        len({(x["run"], x["address"]) for x in reopened}) == len(reopened),
        "duplicate_reopen",
    )
    print(
        "WDA-03R",
        attempts,
        "parser operations,",
        sum(len(x["rows"]) for x in a),
        "historical rows,",
        release(),
    )


if __name__ == "__main__":
    check(Path.cwd().resolve() == ROOT, "run from wda-03r")
    if sys.argv[1:] == ["--seal-publication"]:
        check(not Path("SHA256SUMS").exists(), "published")
        Path("SHA256SUMS").write_bytes(checksums())
    else:
        check(not sys.argv[1:], "usage")
        check(Path("SHA256SUMS").read_bytes() == checksums(), "SHA256SUMS")
        replay()
