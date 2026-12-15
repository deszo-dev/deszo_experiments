"""KG-07A. Only the pinned built-in search program and the audited control can run."""

import argparse
import importlib
from collections import Counter, defaultdict
from decimal import Decimal
import json
import re
import subprocess
import sys
import time
import tomllib
import uuid

from common import (
    ROOT,
    KG,
    PRIVATE,
    PLAN,
    TASKS,
    read,
    git,
    digest,
    sha,
    save,
    create,
    require,
    now,
    local_run,
)
from intent import FILTER, compare, requirements

WRAPPER = ROOT / "agent-search-exec-program"
TRUST = {
    "companies.rs": "09f077e5e69c2e39d8ce5eb66622911e6b56ced20fc4f9d464b36f79b443560f",
    "controls.rs": "1eac000ca4272c5db7413ad823533769e4e466eaaae37bb90c5ee8c10c3f9b54",
    "search.py": "a3b2555520e6c41c58d1c31ba7169b511b3d2c913d130a2e2fb7002236cb39dc",
}
require(
    sha((WRAPPER / "search.py").read_bytes().replace(b"\r\n", b"\n"))
    == TRUST["search.py"],
    "unreviewed wrapper",
)
sys.path.insert(0, str(WRAPPER))
search = importlib.import_module("search")
require(search.HERE == WRAPPER, "wrong search package")

PINS = dict(
    protocol_epoch=PLAN["cohort"]["archive_epoch"],
    data_revision=PLAN["cohort"]["archive_revision"],
)


def preflight():
    pkg = search.PACKAGE
    cfg = pkg / "config.toml"
    require(search.binding(cfg) == PINS, "archive pin")
    c = tomllib.loads(cfg.read_text("utf8"))
    p = pkg / c["profile"]
    profile = read(p / "profile.json")
    require(
        sha((p / "profile.json").read_bytes())
        == "5ec15e09b7c76c8857d8a3155f9090b596fa934ba4710e5c165fb5f55e1783e4",
        "profile pin",
    )
    for f in profile["files"]:
        require(
            sha((p / "deps" / f["name"]).read_bytes()) == f["sha256"], "profile file"
        )
    exe = pkg / "agent-exec-search.exe"
    runner_hash = sha(exe.read_bytes())
    require(
        runner_hash
        == "e726447545f3d49ae24dae3ce58967da8506cf218dcba35e072bf37014a89e9a",
        "runner pin",
    )
    compiler = profile["compiler"]
    from pathlib import Path

    rust = Path(c["rustc"])
    require(
        sha(subprocess.check_output([rust, "-vV"])) == compiler["vv_sha256"],
        "compiler fingerprint",
    )
    return dict(
        **PINS,
        service="company-search/1",
        runner=subprocess.check_output([exe, "--version"], text=True).strip(),
        runner_sha256=runner_hash,
        compiler=compiler,
        rustc_sha256=sha(rust.read_bytes()),
        SDK=profile["libraries"][0],
        profile=profile["profile_id"],
        profile_sha256=sha((p / "profile.json").read_bytes()),
        SDK_sha256=sha((p / "deps/libsearch_agent_lib.rlib").read_bytes()),
        instructions={
            k: sha((pkg / k).read_bytes())
            for k in ("AGENTS.md", "AGENT_EXEC_INSTRUCTIONS.md", "SEARCH_AGENT_LIB.md")
        },
    )


def valid_inn(x):
    return bool(re.fullmatch("[0-9]{10}", x)) and sum(
        int(a) * b for a, b in zip(x[:9], (2, 4, 10, 3, 5, 9, 4, 6, 8))
    ) % 11 % 10 == int(x[9])


def strata(r):
    region = r["region"]
    return (
        3 if region is None or region < 1 else (region >= 40) + (region >= 70),
        (r["revenue_krub"] >= 500000) + (r["revenue_krub"] >= 2000000),
    )


def sample(rows):
    by = defaultdict(list)
    exclusions = []
    for r in rows:
        if valid_inn(r["inn"]):
            by[strata(r)].append(r)
        else:
            exclusions.append([r["company_id"], "not a legal entity INN"])
    for pool in by.values():
        pool.sort(
            key=lambda r: (sha(("1729:" + r["inn"]).encode()), r["inn"]), reverse=True
        )
    chosen = []
    while len(chosen) < PLAN["cohort"]["allocation"] and any(by.values()):
        for k in sorted(by):
            if by[k] and len(chosen) < PLAN["cohort"]["allocation"]:
                chosen.append(by[k].pop())
    groups = sorted(
        {r["inn"] for r in chosen}, key=lambda x: sha(("1729:split:" + x).encode())
    )
    split = {
        k: "calibration" if i < round(len(groups) * 0.30) else "held_out"
        for i, k in enumerate(groups)
    }
    return chosen, split, exclusions


def validate_keys(rows, keys, count, total):
    require(
        len(rows)
        == count
        == len(keys)
        == len(set(keys))
        == len({r["inn"] for r in rows}),
        "population coverage",
    )
    require(
        sorted(keys) == [(x["company_id"], x["inn"]) for x in rows],
        "independent filter IDs",
    )
    require(
        all(a["company_id"] < b["company_id"] for a, b in zip(rows, rows[1:])), "order"
    )
    require(
        all(x["okved"].startswith("25") and x["revenue_krub"] >= 100000 for x in rows),
        "criteria",
    )
    require(sum(r["revenue_krub"] for r in rows) == total, "control sum")


def check_pin_line(line):
    require(
        line.split("\t") == ["PINS", PINS["protocol_epoch"], PINS["data_revision"]],
        "actual service pins",
    )


class Split(Exception):
    pass


class Session:
    def __init__(self):
        self.id = "archive-" + uuid.uuid4().hex[:12]
        self.path = local_run(self.id)
        self.started = now()
        print(self.id, flush=True)
        self.environment = preflight()
        self.receipts = []
        self.errors = []
        for file in [WRAPPER / "companies.rs", KG / "controls.rs"]:
            raw = file.read_bytes()
            require(
                sha(raw.replace(b"\r\n", b"\n")) == TRUST[file.name],
                "unreviewed program",
            )
            create(self.path / file.name, raw)

    def run(self, op, lo=0, hi=0, size=0):
        control = op in ("pins", "stats", "keys")
        source = self.path / ("controls.rs" if control else "companies.rs")
        raw = source.read_bytes()
        require(
            sha(raw.replace(b"\r\n", b"\n")) == TRUST[source.name], "changed program"
        )
        text = (
            f"{op} {lo or '-'} {hi or '-'}"
            if control
            else f"- 25 2025 100000 {lo or '-'} {hi or '-'} {size}"
        )
        for attempt in range(3):
            require(len(self.receipts) < 450, "archive call limit")
            key = f"{len(self.receipts):04d}-{op}"
            path = self.path / (key + ".in")
            inp = create(path, text.encode("ascii"))
            require(
                search.binding(search.PACKAGE / "config.toml") == PINS, "pin changed"
            )
            start = time.monotonic()
            r = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-X",
                    "utf8",
                    WRAPPER / "search.py",
                    "run",
                    source,
                    "--input",
                    path,
                ],
                capture_output=True,
                timeout=90,
            )
            receipt = dict(
                key=key,
                op=op,
                lo=lo,
                hi=hi,
                size=size,
                attempt=attempt,
                program_sha256=sha(raw),
                input_sha256=inp,
                stdout_sha256=create(self.path / (key + ".out"), r.stdout),
                stderr_sha256=create(self.path / (key + ".err"), r.stderr),
                rc=r.returncode,
                wall_ms=round(1000 * (time.monotonic() - start)),
                at=now(),
            )
            self.receipts.append(receipt)
            save(self.path / (key + ".json"), receipt)
            if r.returncode:
                code = next(
                    (
                        s
                        for s in (
                            "Deadline",
                            "QueryTimeout",
                            "timed_out",
                            "output_limit",
                            "CapacityExceeded",
                        )
                        if s.encode() in r.stderr
                    ),
                    "fatal",
                )
                self.errors.append([key, code])
                print(key, code, flush=True)
                if code == "CapacityExceeded" and attempt < 2:
                    time.sleep(4 * 2**attempt)
                    continue
                if code in ("Deadline", "QueryTimeout", "timed_out", "output_limit"):
                    raise Split(code)
                raise ValueError("runner stopped: " + key)
            return verify_execution(r.stdout, receipt, self.environment)
        raise ValueError("capacity")

    def segment(self, lo, hi):
        try:
            count = int(self.run("count", lo, hi))
            ref = self.run("stats", lo, hi)
            expected, total = ref.strip().split("\t")
            require(int(expected) == count, "count vs stats")
            total = Decimal(total) if total != "-" else Decimal(0)
            require(total == int(total), "krub precision")
            keys = [
                (int(x), inn)
                for x, inn in (
                    line.split("\t") for line in self.run("keys", lo, hi).splitlines()
                )
            ]
            rows = []
            cursor = lo
            while True:
                body = self.run("find", cursor, hi, 1001)
                page = search.candidates(body, 1000)
                require(
                    all(
                        cursor < r["company_id"] and (not hi or r["company_id"] <= hi)
                        for r in page["companies"]
                    ),
                    "interval",
                )
                rows.extend(page["companies"])
                if not page["has_more"]:
                    break
                cursor = rows[-1]["company_id"]
            validate_keys(rows, keys, count, total)
            print("complete interval", lo, hi, count, flush=True)
            return [
                dict(
                    lo=lo,
                    hi=hi,
                    count=count,
                    total=int(total),
                    keys=digest(sorted(keys)),
                )
            ], rows
        except Split:
            if hi:
                require(hi - lo > 20000, "unsplittable query")
                mid = (lo + hi) // 2
            else:
                mid = lo + 1_500_000
            a, x = self.segment(lo, mid)
            b, y = self.segment(mid, hi)
            return a + b, x + y

    def collect(self):
        require(not self.run("pins"), "pin probe")
        parts, rows = self.segment(0, 0)
        require(
            not self.run("pins") and self.environment == preflight(),
            "package or pin drift",
        )
        require(
            len({r["inn"] for r in rows})
            == len(rows)
            == sum(p["count"] for p in parts),
            "duplicate or missing",
        )
        selected, split, excluded = sample(rows)
        require(len(selected) == 20, "technical cohort too small")
        first = next(r for r in self.receipts if r["op"] == "find" and r["rc"] == 0)
        candidate = dict(
            schema="CandidateSet/1",
            research_id=self.id,
            **PINS,
            versions=self.environment,
            program_sha256=first["program_sha256"],
            input_sha256=digest([r["input_sha256"] for r in self.receipts]),
            criteria=FILTER,
            rows=rows,
            count=len(rows),
            coverage=dict(population=len(rows), selected=len(selected)),
            selected_ids=[r["company_id"] for r in selected],
            seed=1729,
            complete=True,
            parts=parts,
            split=split,
            exclusions=excluded,
            unresolved=[r["company_id"] for r in selected if not r["name"]],
            receipts=self.receipts,
            output_sha256=digest(rows),
        )
        ch = save(self.path / "candidate.json", candidate)
        req = requirements(selected, ch, first["program_sha256"])
        rh = save(self.path / "requirements.json", req)
        save(
            self.path / "research.json",
            dict(
                prompts=TASKS,
                requirements=rh,
                candidates=ch,
                research_ids=sorted({q["research_id"] for q in req}),
                checks=compare(),
            ),
        )
        summary = dict(
            run=self.id,
            started=self.started,
            ended=now(),
            commit=git("rev-parse", "HEAD"),
            environment=self.environment,
            checks=compare(),
            calls=len(self.receipts),
            errors=self.errors,
            retries=sum(r["attempt"] > 0 for r in self.receipts),
            segments=len(parts),
            count=len(rows),
            selected=len(selected),
            excluded=len(excluded),
            split=dict(Counter(split.values())),
            requirements=len(req),
            candidate_sha256=ch,
            requirements_sha256=rh,
            receipts_sha256=digest(self.receipts),
            program=first["program_sha256"],
            population_sha256=digest(rows),
            selected_sha256=digest(selected),
            control_keys_sha256=digest([p["keys"] for p in parts]),
        )
        save(self.path / "summary.json", summary)
        audit(self.path)
        print(self.id, len(rows), len(selected), len(req), "verified", flush=True)


def verify_execution(raw, receipt, environment):
    d = json.loads(raw)
    e = d["execution"]
    require(
        all(d[k] == v for k, v in PINS.items())
        and d["program_sha256"] == receipt["program_sha256"]
        and e["toolchain"]["release"] == environment["compiler"]["release"]
        and e["version"] == "agent-exec/1.1"
        and e["status"] == "complete"
        and e["output_complete"] is True
        and e["error"] is None
        and e["compiler_exit_code"] == e["guest_exit_code"] == 0,
        "runner completeness",
    )
    text = e["guest_stdout"]
    require(len(text.encode()) <= 1048576, "output_limit")
    if receipt["op"] in ("stats", "keys", "pins"):
        line, _, text = text.partition("\n")
        check_pin_line(line)
    return text


def audit(path):
    c = read(path / "candidate.json")
    s = read(path / "summary.json")
    require(
        sha((path / "candidate.json").read_bytes()) == s["candidate_sha256"]
        and digest(c["receipts"]) == s["receipts_sha256"]
        and c["complete"] is True,
        "candidate manifest",
    )
    bodies = {}
    for r in c["receipts"]:
        key = r["key"]
        inp = (path / (key + ".in")).read_bytes()
        out = (path / (key + ".out")).read_bytes()
        require(
            sha(inp) == r["input_sha256"]
            and sha(out) == r["stdout_sha256"]
            and sha((path / (key + ".err")).read_bytes()) == r["stderr_sha256"]
            and read(path / (key + ".json")) == r,
            "raw receipt",
        )
        op, lo, hi = r["op"], r["lo"], r["hi"]
        control = op in ("stats", "keys", "pins")
        source = path / ("controls.rs" if control else "companies.rs")
        wanted = (
            f"{op} {lo or '-'} {hi or '-'}"
            if control
            else f"- 25 2025 100000 {lo or '-'} {hi or '-'} {r['size']}"
        )
        require(
            inp == wanted.encode()
            and sha(source.read_bytes()) == r["program_sha256"]
            and sha(source.read_bytes().replace(b"\r\n", b"\n")) == TRUST[source.name],
            "input binding",
        )
        if not r["rc"]:
            bodies[op, lo, hi] = verify_execution(out, r, s["environment"])
    require(("pins", 0, 0) in bodies and c["criteria"] == FILTER, "archive control")
    reconstructed = []
    last = 0
    for part in c["parts"]:
        lo, hi = part["lo"], part["hi"]
        require(last == lo and (not hi or hi > lo), "non-contiguous bounds")
        last = hi
        count = int(bodies["count", lo, hi])
        a, b = bodies["stats", lo, hi].strip().split("\t")
        keys = [
            (int(x), inn)
            for x, inn in (
                line.split("\t") for line in bodies["keys", lo, hi].splitlines()
            )
        ]
        rows = []
        cursor = lo
        while True:
            page = search.candidates(bodies["find", cursor, hi], 1000)
            require(
                all(
                    cursor < r["company_id"] and (not hi or r["company_id"] <= hi)
                    for r in page["companies"]
                ),
                "range",
            )
            rows.extend(page["companies"])
            if not page["has_more"]:
                break
            cursor = rows[-1]["company_id"]
        validate_keys(rows, keys, count, Decimal(b if b != "-" else "0"))
        require(
            count == int(a) == part["count"] and part["keys"] == digest(sorted(keys)),
            "control",
        )
        reconstructed.extend(rows)
    require(
        last == 0
        and reconstructed == c["rows"]
        and digest(reconstructed) == c["output_sha256"] == s["population_sha256"]
        and len({r["inn"] for r in reconstructed}) == len(reconstructed) == c["count"],
        "population",
    )
    selected, split, ex = sample(c["rows"])
    require(
        c["selected_ids"] == [r["company_id"] for r in selected]
        and c["split"] == split
        and c["exclusions"] == ex,
        "sample",
    )
    require(
        requirements(selected, s["candidate_sha256"], c["program_sha256"])
        == read(path / "requirements.json")
        and sha((path / "requirements.json").read_bytes()) == s["requirements_sha256"],
        "requirements",
    )
    return s


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--audit")
    args = parser.parse_args()
    if args.audit:
        print(audit(PRIVATE / args.audit)["run"], "verified")
    else:
        Session().collect()
