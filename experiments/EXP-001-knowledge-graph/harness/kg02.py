"""KG-02 author replay: B0/B1, then persistent Oxigraph B4. No load generator."""

import argparse
import json
import sys
import tomllib
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fixtures import adversarial, history
from fixtures.generate import ROOT, encode, generate, sha
from harness import integrity, isolated, oxbuild, oxigraph, run as pg, temporal
from harness.check import verify, require, digest, proof_chain
from harness.negative_controls import check_tampering


def read(path):
    return json.loads(path.read_bytes())


def sources():
    paths = [
        ROOT / "fixtures/history.py",
        ROOT / "fixtures/integrity.py",
        ROOT / "adapters/oxigraph/Cargo.toml",
        ROOT / "adapters/oxigraph/Cargo.lock",
        *(ROOT / "adapters/oxigraph/src").glob("*.rs"),
    ]
    return pg.sources() | {
        p.relative_to(ROOT).as_posix(): sha(p.read_bytes().replace(b"\r\n", b"\n"))
        for p in paths
    }


def check_control(data, gold):
    old = ROOT / "runs/exp001-kg01-692798b977a3"
    prior = read(old / "run.json")
    require(
        prior["input_sha256"] == digest(data)
        and prior["bindings_sha256"] == digest(gold),
        "history changed",
    )
    require(
        sha((old / "cases.jsonl").read_bytes()) == prior["cases_sha256"],
        "control changed",
    )
    require(prior["first_query"] == data["queries"][0], "counterexample")
    idx = {t: {r["id"]: r for r in rows} for t, rows in data["tables"].items()}
    rejected = 0
    for line in (old / "cases.jsonl").read_bytes().splitlines():
        case = json.loads(line)
        if case["match"]:
            continue
        q = next(
            q
            for q, g in zip(data["queries"], gold, strict=True)
            if g["name"] == case["case"]
        )
        (link,) = case["proof"]
        # These old decisions all relied on a temporally impossible or uncertain observation.
        try:
            proof_chain(link, idx, q)
        except ValueError as err:
            require(
                str(err)
                in {
                    "valid_from not established",
                    "valid_to not established",
                    "inactive assertion",
                },
                f"unexpected rejection {err}",
            )
            rejected += 1
    require(rejected == 12, "old unsafe evidence")
    return rejected


def prepare(run, out, meta):
    entries = tomllib.loads(
        (ROOT / "adapters/oxigraph/Cargo.lock").read_text(encoding="utf8")
    )["package"]
    pin = isolated.PINS["oxigraph"]
    require(
        any(
            e["name"] == "oxigraph"
            and e["version"] == pin["version"]
            and e["checksum"] == pin["sha256"]
            for e in entries
        ),
        "unexpected Oxigraph build",
    )
    require(all(e["name"] != "postgres" for e in entries), "unexpected PG dependency")
    crates = list(
        pg.dependencies(ROOT / "adapters/oxigraph/Cargo.lock", oxbuild.VENDOR)
    )
    (out / "crates.tsv").write_text(
        "\n".join(["crate\tversion\tlicense", *crates]) + "\n",
        encoding="utf8",
        newline="\n",
    )
    oxbuild.ensure_binary(run)
    meta["oxigraph"] = {
        "version": pin["version"],
        "crate_sha256": pin["sha256"],
        "builder": oxbuild.BUILD,
        "libclang_wheel_sha256": oxbuild.SHA,
        "binary_sha256": sha(oxbuild.BINARY.read_bytes()),
        "runtime": isolated.image("rust"),
        "locked_dependencies": len(crates),
        "limits": isolated.ENV["stack_limits"],
    }


def postgres(run, work, out, meta, temporal_data):
    run_id = pg.run(False)
    local = ROOT / "runs/local" / run_id
    report = local / "report"
    reference = ROOT / "runs/exp001-kg01-6f457d159011"
    original = read(reference / "run.json")
    replay = read(report / "run.json")
    require(
        replay["status"] == "PASS" and replay["commit"] == meta["commit"],
        "PG reference run",
    )
    require(
        original["answers_sha256"] == replay["answers_sha256"]
        and original["adversarial"]["answers_sha256"]
        == replay["adversarial"]["answers_sha256"],
        "PG answers changed",
    )
    same = {}
    for file in (
        "cases.jsonl",
        "summary.json",
        "storage.json",
        "examples.json",
        "crates.tsv",
        "adversarial.jsonl",
    ):
        content = (report / file).read_bytes()
        require(content == (reference / file).read_bytes(), f"KG-01 regression: {file}")
        same[file] = sha(content)
    meta["postgres"] = {
        k: replay[k]
        for k in (
            "run",
            "python",
            "jsonschema",
            "binary_sha256",
            "postgres",
            "answers_sha256",
            "rejected_mutations",
            "space",
            "adversarial",
        )
    }
    meta["postgres"]["identical_to_kg01"] = same
    pg.save(out / "postgres-plans.json", read(report / "plans.json"))
    data, gold = temporal_data
    path = work / "pg-history"
    path.mkdir()
    history_doc, space = temporal.postgres(run + "-history", path, data)
    pairs = history_doc["answers"]
    pg_history, stats = temporal.validate(data, gold, pairs)
    meta["postgres"]["history"] = {
        "space": space,
        "metrics": stats,
        "answers_sha256": digest(pairs),
    }
    pg.save(
        out / "history-example.json",
        dict(query=data["queries"][0], answer=pairs[0]["B1"]),
    )
    d0 = read(local / "raw.json")
    extra = read(local / "adversarial.json")
    meta["postgres"]["cache_roundtrips"] = {
        "d0": d0["cache_roundtrips"],
        "extra": extra["cache_roundtrips"],
        "history": history_doc["cache_roundtrips"],
    }
    return {
        "d0": d0["answers"]["B1"],
        "extra": [a["B1"] for a in extra["answers"]],
        "history": [a["B1"] for a in pairs],
    }, pg_history


def compare(suite, data, gold, doc, stats, reference, out):
    actual = doc["answers"]["B4"]
    if suite == "d0":
        summary, records = verify(doc, data, gold, embedded=True)
        pg.save(out / "summary.json", summary)
        require(not summary["failures"], f"D0 failures: {summary['failures'][:3]}")
        stats["rejected_mutations"] = check_tampering(doc, data, gold)
        stats["metrics"] = summary["metrics_vs_common_gold"]["B4"]
        pg.save(out / "plans.json", doc["plans"])
        pg.save(out / "operations.json", doc["operations"])
        pg.save(
            out / "examples.json",
            {
                f"{g['case']}/{g['step']}": a
                for g, a in zip(gold, actual, strict=True)
                if g["case"] in {"T01", "T03", "T14", "T33", "T49", "E58"}
            },
        )
    else:
        records, metrics = temporal.validate(data, gold, [{"B4": a} for a in actual])
        stats["metrics"] = metrics["B4"]
    different = []
    for n, (expected, a) in enumerate(zip(reference, actual, strict=True)):
        records[n]["postgres_id"] = expected["id"]
        if encode(expected) != encode(a):
            different.append(dict(n=n, case=records[n]["case"], B1=expected, B4=a))
    if different:
        pg.save(out / f"{suite}-differences.json", different)
        raise ValueError(f"{suite}: {len(different)} different answers")
    stats.update(
        input_sha256=digest(data),
        bindings_sha256=digest(gold),
        B1_sha256=digest(reference),
        B4_sha256=digest(actual),
        equal_full_answers=len(actual),
    )
    print(
        suite,
        len(actual),
        "full answers equal,",
        stats["reopened"],
        "repeated after restart",
        flush=True,
    )
    return records


def run(record):
    run_id = oxbuild.run_id()
    work = ROOT / "runs/local" / run_id
    work.mkdir(parents=True)
    out = (ROOT / "runs" / run_id) if record else work / "report"
    out.mkdir()
    print(run_id, flush=True)
    meta = dict(
        run=run_id,
        started_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        commit=isolated.output("git", "rev-parse", "HEAD"),
        working_tree_modified=bool(
            isolated.output("git", "status", "--porcelain", "--", ".")
        ),
        sources=sources(),
        mode="KG-02 author correctness",
        independent_run="NOT RUN",
        benchmark="NOT RUN",
        space={},
        suites={},
    )
    try:
        meta.update(isolated.host())
        before = meta["space"]["before"] = isolated.resources()
        isolated.check_space(before, before)
        data, gold, _ = generate()
        suites = {
            "d0": (data, gold),
            "extra": adversarial.build(),
            "history": history.build(),
        }
        meta["rejected_historical_proofs"] = check_control(*suites["history"])
        prepare(run_id, out, meta)
        meta["space"]["built"] = isolated.resources()
        isolated.check_space(before, meta["space"]["built"])
        references, history_cases = postgres(run_id, work, out, meta, suites["history"])
        with (out / "cases.jsonl").open("wb") as stream:
            for name, (data, gold) in suites.items():
                doc, stats = oxigraph.execute(run_id, work / name, name, data, before)
                require(
                    doc["cache_roundtrips"]
                    == meta["postgres"]["cache_roundtrips"][name]
                    == len(data["queries"]),
                    f"{name} cache replay",
                )
                stats["cache_roundtrips"] = doc["cache_roundtrips"]
                meta["suites"][name] = stats
                records = compare(name, data, gold, doc, stats, references[name], out)
                for row in records + (history_cases if name == "history" else []):
                    stream.write(encode({"suite": name, **row}) + b"\n")
        meta["integrity"] = integrity.run(run_id, work / "integrity", out, before)
        meta["space"]["after"] = isolated.resources()
        isolated.check_space(before, meta["space"]["after"])
        require(
            sources() == meta["sources"]
            and isolated.output("git", "rev-parse", "HEAD") == meta["commit"],
            "sources changed",
        )
        meta["status"] = "PASS"
    except BaseException as error:
        meta.update(status="FAILED", error=str(error))
        raise
    finally:
        meta["ended_utc"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        pg.save(out / "run.json", meta)
        checks = [f"{sha(f.read_bytes())}  {f.name}" for f in sorted(out.iterdir())]
        (out / "SHA256SUMS").write_text(
            "\n".join(checks) + "\n", encoding="utf8", newline="\n"
        )
        print(out.relative_to(ROOT), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--record", action="store_true", help="publish compact results in runs/<run-id>"
    )
    run(parser.parse_args().record)
