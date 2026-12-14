"""Offline evidence review. Recompute hashes and check proofs, without executing a DB."""

import argparse
import json
from pathlib import Path

from fixtures import adversarial, history, integrity
from fixtures.generate import generate, sha
from harness import kg03, kg03_checks, oxigraph, integrity as write_controls
from harness.check import digest, require
from harness.kg02 import read


def review(folder):
    files = {
        p.name: sha(p.read_bytes())
        for p in folder.iterdir()
        if p.is_file() and p.name != "SHA256SUMS"
    }
    lines = (folder / "SHA256SUMS").read_text(encoding="ascii").splitlines()
    require(lines == [f"{files[k]}  {k}" for k in sorted(files)], "artifact checksums")
    meta = read(folder / "run.json")
    require(meta["status"] == "PASS" and not meta["working_tree_modified"], "final run")
    require(
        kg03.sources() == meta["sources"], f"check out source commit {meta['commit']}"
    )
    prior = read(kg03.PRIOR)["suites"]
    data, gold, _ = generate()
    cases = iter(map(json.loads, (folder / "cases.jsonl").read_bytes().splitlines()))
    suites = dict(d0=(data, gold), extra=adversarial.build(), history=history.build())
    for name, (data, gold) in suites.items():
        s = meta["suites"][name]
        require(
            digest(data) == s["input_sha256"] == prior[name]["input_sha256"]
            and digest(gold) == s["bindings_sha256"] == prior[name]["bindings_sha256"],
            f"{name} inputs",
        )
        answers = []
        early = []
        for q, g in zip(data["queries"], gold, strict=True):
            row = next(cases)
            a = row["answer"]
            require(
                row["suite"] == name
                and row["case"] == g.get("name", g.get("case"))
                and row["step"] == g.get("step")
                and row["snapshot"] == q["snapshot"]
                and row["query"] == q["id"] == a["requirement"]
                and row["sha256"] == digest(a),
                "case binding",
            )
            answers.append(a)
            if q["snapshot"] == 1:
                early.append(a)
        expected = digest(answers)
        require(
            expected
            == s["B1_sha256"]
            == prior[name]["B1_sha256"]
            == prior[name]["B4_sha256"]
            == s["B4_prior_sha256"],
            "reference answers",
        )
        for key in (
            "k1",
            "final",
            "probes",
            "operations",
            "post_erase",
            "multi_source",
        ):
            require(s["B2"].get(key) == s["B3"].get(key), f"{name} {key}")
        for arm in ("B2", "B3"):
            r = s[arm]
            targeted = r["targeted"]
            require(
                targeted["answers_sha256"] == expected == targeted["reopened_sha256"]
                and targeted["k1"]["sha256"] == digest(early)
                and targeted["k1"]["count"] == len(early),
                f"{arm} rooted reads",
            )
            if name == "d0":
                runs = r["isolated_reads"]
                require(
                    set(runs) == {"targeted", "batch"}
                    and all(
                        x["count"] == len(answers) and x["answers_sha256"] == expected
                        for x in runs.values()
                    ),
                    "isolated mode",
                )
                plans = read(folder / f"{arm}-targeted.json")
                require(
                    set(plans) == {"proof", "paths"}
                    and all(x["explain"] for x in plans.values())
                    and "Arc*1.." in plans["paths"]["query"],
                    "targeted plans",
                )
            if name == "extra":
                multi = r["multi_source"]
                require(multi["reopened"] is True, "missing repeat after erasure")
                kg03_checks.verify_pairs(data, answers, multi["log"], multi["after"])
            require(
                r["full_answers"] == r["reopened"] == len(answers)
                and r["answers_sha256"] == expected == r["reopened_sha256"],
                f"{name} {arm} answer digest",
            )
            require(
                r["k1"]["answers"] == dict(count=len(early), sha256=digest(early)),
                "K1 replay",
            )
            for phase, k in (("k1", 1), ("final", 2)):
                tables = {
                    t: [x for x in rows if x.get("at", 1) <= k]
                    for t, rows in data["tables"].items()
                }
                require(
                    r[phase]["records"] == oxigraph.table_hashes(tables),
                    f"{arm} {phase} records",
                )
            summary = kg03.validate_suite(name, data, gold, r, arm, answers)
            require(summary == r["summary"], f"{arm} {name} summary")
        if name == "d0":
            projection = read(folder / "projection.json")
            kg03_checks.check_lag(
                data,
                answers,
                projection["first"],
                projection["second"],
                s["B2"]["final"],
            )
        print(name, len(answers), "common answers verified,", len(early), "K1")
    require(next(cases, None) is None, "unexpected cases")
    fixture = integrity.build()
    control = write_controls.control(fixture)["B1"]
    records = list(
        map(json.loads, (folder / "integrity.jsonl").read_bytes().splitlines())
    )
    docs = {}
    for arm in ("B2", "B3"):
        writes = [
            {k: r[k] for k in ("case", "record", "table", "sha256")} | r[arm]
            for r in records
        ]
        docs[arm] = dict(
            writes=writes,
            unchanged=meta["integrity"]["unchanged"],
            valid=control["valid"],
            research=control["research"],
        )
        require(
            digest(docs[arm]) == meta["integrity"]["raw_sha256"][arm],
            f"{arm} write outcomes",
        )
    require(kg03_checks.verify_writes(fixture, docs) == records, "integrity replay")
    print(
        "59 write probes per engine, four erasures per engine and AGE recovery verified"
    )
    print(len(files), "artifacts,", len(meta["sources"]), "sources,", meta["commit"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    review(parser.parse_args().folder)
