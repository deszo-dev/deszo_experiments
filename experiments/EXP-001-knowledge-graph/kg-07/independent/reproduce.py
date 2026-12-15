"""Rebuild and compare pinned D0 on the current PostgreSQL harness.
Run from the directory containing Cargo.lock, fixtures, harness and kg-00.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path.cwd()))
from datetime import datetime, timezone
import importlib.metadata
import json
import platform
import subprocess
import uuid
import runpy
from harness import isolated as env, kg05_review as audit, run as pg
from harness.check import digest, require, proof_chain
from collections import Counter
from fixtures import history, integrity
from harness import kg02, temporal, integrity as checker
from fixtures import generate as gen
from fixtures.generate import ROOT, sha, encode

run = "exp001-kg07e-" + uuid.uuid4().hex[:12]
print(run, flush=True)
work = ROOT / "runs/local" / run
out = work / "report"
out.mkdir(parents=True)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def read(p):
    return json.loads(p.read_bytes())


def git(*args):
    return env.output("git", *args)


def save():
    pg.save(out / "run.json", meta)
    (out / "SHA256SUMS").write_text(
        audit.checksums(out), encoding="ascii", newline="\n"
    )


meta = dict(
    run=run,
    phase="KG-07E",
    mode="independent technical reproduction, PostgreSQL",
    started_utc=now(),
    commit=git("rev-parse", "HEAD"),
    dirty=bool(git("status", "--porcelain")),
    sources=audit.sources(),
    python=platform.python_version(),
    jsonschema=importlib.metadata.version("jsonschema"),
    host=env.host(),
    environment=env.ENV,
    status="RUNNING",
    space={"before": env.resources()},
)
audit.verify_sources(meta)
audit.verify_sources(meta | {"commit": "8eddb2cc591a1a6444ed0f3261f94706c1ad5c42"})


def space(key):
    snap = meta["space"][key] = env.resources()
    env.check_space(meta["space"]["before"], snap)


space("preflight")
save()
subprocess.run([sys.executable, "-B", "-X", "utf8", "kg-00/verify.py"], check=True)
manifest = read(ROOT / "fixtures/manifest.json")
try:
    gen.generate()
except ValueError as exc:
    require(
        str(exc) == "D0 differs from fixtures/manifest.json",
        "unexpected generation error",
    )
else:
    raise RuntimeError("unexpected D0 CLI success, recheck source pins")
origin = "750328021cadc14bef6fb5168954f50a1ffc022c"
src = "fixtures/generate.py"
frozen = work / "frozen"
for p in [*manifest["sources"], "kg-00/plan.json", "fixtures/manifest.json"]:
    b = subprocess.check_output(
        ["git", "show", origin + ":" + git("rev-parse", "--show-prefix") + p]
    )
    if p in manifest["sources"]:
        require(sha(b) == manifest["sources"][p], p)
    if p != src:
        require(b == (ROOT / p).read_bytes(), p)
    (frozen / p).parent.mkdir(parents=True, exist_ok=True)
    (frozen / p).write_bytes(b)
d, g, m = runpy.run_path(str(frozen / src))["generate"]()
require(m == manifest, "frozen manifest")
data, gold = gen.build()
gen.check_schema("d0", data)
gen.validate_records(data)
for name, v in [("input.json", data), ("bindings.json", gold)]:
    require(
        encode(v) == (frozen / "fixtures/generated" / name).read_bytes()
        and digest(v) == manifest["files"][name],
        name,
    )
meta.update(
    dataset=m["files"],
    generator=dict(
        frozen_commit=origin,
        frozen_sha256=manifest["sources"][src],
        current_sha256=sha((ROOT / src).read_bytes()),
        identical_bytes=True,
        cli="FAIL: D0 differs from fixtures/manifest.json",
    ),
)
save()
print("D0 matched both frozen byte sequences; rebuilding offline", flush=True)
env.build(run)
space("built")
meta["binary_sha256"] = sha(env.BINARY.read_bytes())
(out / "crates.tsv").write_text(
    "\n".join(["crate\tversion\tlicense", *pg.dependencies()]) + "\n",
    encoding="utf8",
    newline="\n",
)
save()
raw = work / "raw.json"
env.execute(
    run, raw, meta["space"], frozen / "fixtures/generated/input.json", mode="verify"
)
space("d0")
pg.collect(raw, data, gold, out, meta)
save()
meta["adversarial"] = pg.adversarial.run(run, work, out)
space("extra")
save()
print("D0 / extra done", flush=True)
hist = ROOT / "runs/exp001-kg02-fdffcf6d5b35"
d0 = ROOT / "runs/exp001-kg01-6f457d159011"
prop = ROOT / "runs/exp001-kg03-50e3fc75900a"
for p in (hist, d0, prop):
    audit.validate_checksums(p)
old = read(hist / "run.json")
oldpg = read(d0 / "run.json")
require(
    meta["answers_sha256"] == oldpg["answers_sha256"]
    and meta["adversarial"]["answers_sha256"] == oldpg["adversarial"]["answers_sha256"],
    "KG01 answers",
)
names = (
    "cases.jsonl",
    "summary.json",
    "storage.json",
    "examples.json",
    "crates.tsv",
    "adversarial.jsonl",
)
meta["kg01_bytes"] = {n: (out / n).read_bytes() == (d0 / n).read_bytes() for n in names}
print("KG01 file equality", meta["kg01_bytes"])
require(all(meta["kg01_bytes"].values()), "different KG01 evidence")
save()
h, b = history.build()
meta["rejected_historical_proofs"] = kg02.check_control(h, b)
path = work / "history"
path.mkdir()
doc, s = temporal.postgres(run + "-history", path, h)
cases, stats = temporal.validate(h, b, doc["answers"])
require(len(cases) == 30 and all(t["match"] for t in cases), "history")
(out / "history.jsonl").write_bytes(b"".join(encode(c) + b"\n" for c in cases))
meta["history"] = dict(
    input_sha256=digest(h),
    bindings_sha256=digest(b),
    answers_sha256=digest(doc["answers"]),
    metrics=stats,
    space=s,
)
require(
    meta["history"]["answers_sha256"] == old["postgres"]["history"]["answers_sha256"],
    "history digest",
)
suites = {"d0": read(raw), "extra": read(work / "adversarial.json"), "history": doc}
meta["cache_roundtrips"] = {k: v["cache_roundtrips"] for k, v in suites.items()}
require(
    meta["cache_roundtrips"] == {"d0": 118, "extra": 34, "history": 15},
    "cache coverage",
)
for k, v in suites.items():
    full = v["answers"]["B1"] if k == "d0" else [r["B1"] for r in v["answers"]]
    require(
        digest(full)
        == old["suites"][k]["B1_sha256"]
        == read(prop / "run.json")["suites"][k]["B1_sha256"],
        "historical parity " + k,
    )
space("history")
save()
print("history OK")
inp = integrity.build()
ref = old["integrity"]
require(digest(inp) == ref["input_sha256"], "integrity input")
payload = work / "integrity.json"
payload.write_bytes(encode(inp))
resp = work / "integrity-response.json"
s = {"before": env.resources()}
env.execute(run + "-integrity", resp, s, payload, mode="integrity")
space("integrity")
r = read(resp)
orig = checker.control(inp)["B1"]
require(
    r["valid"] == orig["valid"] and r["research"] == orig["research"],
    "positive materializations",
)
gen.check_schema("assessment", r["valid"])
require(
    r["valid"]["status"] == "SATISFIED" and len(r["valid"]["proof"]) == 2,
    "positive control",
)
idx = {k: {t["id"]: t for t in rows} for k, rows in inp["seed"]["tables"].items()}
for item in r["valid"]["proof"]:
    proof_chain(item, idx, inp["seed"]["queries"][0])
require(
    r["before"] == r["after"] == checker.READER and r["private_write_denied"] is True,
    "reader",
)
expected = {a["case"]: a for a in audit.read_lines(hist / "integrity.jsonl")}
require(len(expected) == 59, "integrity reference")
for row in r["writes"]:
    prev = expected.pop(row["case"])
    require(
        all(row[k] == prev[k] for k in ("table", "record", "sha256"))
        and row["accepted"] is False
        and row["reason"] == prev["B1"]["reason"],
        "probe " + row["case"],
    )
counts = dict(Counter(t["case"].split("/")[0] for t in r["writes"]))
require(
    not expected and counts == {"R01": 21, "R02": 32, "cache": 6},
    "incomplete integrity",
)
meta["integrity"] = dict(
    input_sha256=digest(inp),
    response_sha256=digest(r),
    rejected=counts,
    before=r["before"],
    after=r["after"],
    private_write_denied=r["private_write_denied"],
    space=s,
)
require(digest(r) == ref["B1"]["response_sha256"], "full integrity response")
(out / "integrity.json").write_bytes(encode(r) + b"\n")
print("Integrity OK", counts)
require(
    not git("status", "--porcelain") and audit.sources() == meta["sources"],
    "source changed",
)
space("after")
meta.update(
    ended_utc=now(),
    status="PASS",
    scope="D0, adversarial, history and integrity under frozen generator. Unmodified CLI failed before database start.",
)
save()
audit.validate_checksums(out)
print(run, "PASS")
