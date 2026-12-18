"""Pin the accepted reader and local protocol before either blind pass."""

import importlib.metadata as metadata
import os
import platform
import subprocess
import sys
from pathlib import Path

import psutil

from common import ROOT, input_hash, load, require, save, sha
from supervisor import LIMITS

READER = "a6afc045998b0c63eec5b4eb166de1a491661b87"
ACCEPTED = "54ca5bbe5a18efdc3b14ea7161800d05403db492"
ACCEPTANCE_HASH = "5cc0ce0f0a7c02d5b8de1c38ecf55923ae44660f22a4c4b2be4bd8796003979a"


def digest(path):
    return sha(path.read_bytes())


def code():
    refs = [
        "common.py",
        "packet.py",
        "run.py",
        "worker.py",
        "supervisor.py",
        "cli.py",
        "client.rs",
        "score.py",
        "reopen.py",
        "adapters.py",
        "extract.py",
        "history.py",
        "r4.py",
        "make_open.py",
        "controls.py",
        "test_lab.py",
        "register.py",
        "PROTOCOL.md",
        "partition.json",
        "requirements.lock",
        "../reports/WDA-04-plan.md",
        "../DOCUMENT_HANDOFF.md",
        "example.json",
    ]
    return {k: input_hash(k) for k in refs} | {
        p.relative_to(ROOT).as_posix(): digest(p)
        for d in ("templates", "schemas", "open", "controls", "checks", "dev")
        for p in sorted((ROOT / d).rglob("*"))
        if p.is_file()
    }


def binding(reader):
    require(digest(reader / "acceptance.json") == ACCEPTANCE_HASH, "acceptance_hash")
    gate = load(reader / "acceptance.json")
    require(
        gate["contract_commit"] == READER and gate["R2"] == gate["R3"] == "PASS",
        "reader_gate",
    )
    lock = load(reader / "freeze.json")
    selected = {
        k: v
        for k, v in lock["inputs"].items()
        if k.endswith((".py", ".lock"))
        or k in ("candidate.schema.json", "profiles.json")
    }
    hashes = {**selected, **lock["modules"], **lock["binaries"]}
    for k, h in hashes.items():
        require(digest(reader / k) == h, "reader_file " + k)
    require(
        gate["schema_sha256"] == hashes["candidate.schema.json"]
        and gate["profiles_sha256"] == hashes["profiles.json"],
        "reader_pin",
    )
    return dict(
        api=READER,
        decision=ACCEPTED,
        gate=ACCEPTANCE_HASH,
        digests=hashes,
        formats=gate["formats"],
    )


def environment():
    require(
        sys.version_info[:2] == (3, 11)
        and sys.flags.optimize == 0
        and sys.platform == "win32",
        "environment",
    )
    for line in (ROOT / "requirements.lock").read_text().splitlines():
        name, version = line.split("==")
        require(metadata.version(name) == version, "dependency " + name)
    return dict(
        windows=platform.version(),
        python=platform.python_version(),
        memory=psutil.virtual_memory().total,
        cpus=os.cpu_count(),
        limits=LIMITS,
        interpreter=digest(Path(sys._base_executable)),
    )


def registration(reader):
    for name in ("gold.json", "manifest.json"):
        require(
            digest(ROOT / "open" / name) == load(ROOT / "partition.json")["open"][name],
            "open_inputs",
        )
    for entry in load(ROOT / "checks/guard.json").values():
        require(
            entry["observed"] == entry["expected"] and not entry["cost"]["remaining"],
            "guard",
        )
    return dict(
        reader=binding(reader),
        environment=environment(),
        files=code(),
        inputs=load(ROOT / "partition.json"),
    )


def check_freeze(reader):
    current = registration(reader)
    require(current == load(ROOT / "freeze.json"), "registration_changed")
    return current


if __name__ == "__main__":
    reader = Path(sys.argv[1]).resolve()
    if "--write" in sys.argv:
        require(
            all(
                not (ROOT / f).exists()
                for f in ("freeze.json", "seal.json", "sealed", "holdout")
            ),
            "late_registration",
        )
        subprocess.run(
            ["git", "-C", str(reader), "merge-base", "--is-ancestor", ACCEPTED, "HEAD"],
            check=True,
        )
        save(ROOT / "freeze.json", registration(reader))
    check_freeze(reader)
    print(digest(ROOT / "freeze.json"))
