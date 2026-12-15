"""Shared isolated execution and provenance for KG-05R and KG-06."""

import json
import shutil
import uuid
from contextlib import contextmanager
from fixtures.generate import ROOT, encode, sha
from harness import (
    isolated as env,
    kg05_build as build,
    kg05_review as audit,
    kg05b_stack as runner,
    kg05_stack as stack,
)
from harness.kg05 import now, save
from harness.check import require

PLAN = json.loads((ROOT / "fixtures/kg06_plan.json").read_bytes())


def read(folder, phase):
    audit.validate_checksums(folder)
    m = json.loads((folder / "run.json").read_bytes())
    require(
        m["status"] == "PASS"
        and m["phase"] == phase
        and m["plan"] == PLAN
        and m["environment"] == env.ENV,
        "protocol",
    )
    audit.verify_sources(m)
    for snap in m["space"].values():
        env.check_space(m["space"]["before"], snap)
    return m


class Experiment:
    def __init__(self, phase, record):
        name = "exp001-" + phase.lower().replace("-", "") + "-" + uuid.uuid4().hex[:12]
        print(name, flush=True)
        self.work = ROOT / "runs/local" / name
        self.out = self.work / "report"
        self.out.mkdir(parents=True)
        self.record = record
        start = runner.resources()
        env.check_space(start, start)
        build.ensure(name + "-compiler", False)
        m = self.m = dict(
            phase=phase,
            run=name,
            status="RUNNING",
            plan=PLAN,
            started_utc=now(),
            commit=env.output("git", "rev-parse", "HEAD"),
            sources=audit.sources(),
            dirty=bool(
                env.output(
                    "git",
                    "status",
                    "--porcelain",
                    "--",
                    "fixtures",
                    "harness",
                    "adapters",
                    "kg-00",
                    "PROTOCOL.md",
                    "Cargo.lock",
                    "Cargo.toml",
                )
            ),
            environment=env.ENV,
            host=env.host(),
            images={k: env.image(k) for k in ("rust", "postgres")},
            binary_sha256=sha(build.PG.read_bytes()),
            space={"before": start},
            phase_limit_s=1800,
            db={},
        )
        if record:
            audit.verify_sources(m)

    def check(self, key):
        self.m["space"][key] = snap = runner.resources()
        env.check_space(self.m["space"]["before"], snap)
        save(self.out / "run.json", self.m)

    @contextmanager
    def store(self, label):
        self.name = self.m["run"] + "-" + label
        with stack.store(self.name, "B1-C") as volume:
            self.volume = volume
            yield
        self.check(label + "-closed")

    def call(self, arm, phase, source, key):
        print(phase, key, now(), flush=True)
        dest = self.work / (key + ".jsonl")
        db = runner.invoke(
            self.name,
            self.volume,
            arm,
            phase,
            source,
            dest,
            key,
            self.m["space"]["before"],
            self.m["space"],
        )
        self.m["db"][key] = db
        self.check(key)
        return dest

    def output(self, key, obj):
        (self.out / key).write_bytes(encode(obj) + b"\n")

    def close(self, verify):
        require(self.m["sources"] == audit.sources(), "source drift")
        self.m.update(status="PASS", ended_utc=now())
        save(self.out / "run.json", self.m)
        (self.out / "SHA256SUMS").write_text(
            audit.checksums(self.out), encoding="ascii", newline="\n"
        )
        if self.record:
            verify(self.out)
            shutil.copytree(self.out, ROOT / "runs" / self.m["run"])
        return self.out
