"""Stdlib-only verification, including independent A/B/C scores and exports."""

import gzip
import json
import os
import sys

from common import ROOT, input_hash, load, offline, require, sha
from packet import fetch
from reopen import reopen
from summary import products

REGISTRATION = "b8801ec8687de183e64d985a051d889337c1f45bc52a44f5d2f194907ceb84f1"
SEAL = "f2fef82e47d00effbade061fd3bfbe2f621d710aed1b2539b49511a6e1d905cf"


def listing():
    external = ["../reports/WDA-04.md", "../reports/WDA-04.csv"]
    files = []
    for parent, dirs, names in os.walk(ROOT):
        dirs[:] = [
            d
            for d in dirs
            if d not in (".temp", ".venv", ".ruff_cache", "__pycache__", "target")
        ]
        for name in names:
            p = ROOT / parent / name
            rel = p.relative_to(ROOT).as_posix()
            if rel == "SHA256SUMS" or p.name == "revoked.local.json":
                continue
            require(
                not p.is_symlink() and p.resolve().is_relative_to(ROOT),
                "outside_archive",
            )
            files.append(rel)
    return "".join(
        input_hash(name) + "  " + name + "\n"
        for name in sorted(files + external, key=str.encode)
    ).encode()


def verify_chain():
    require(input_hash("freeze.json") == REGISTRATION, "registration")
    fr = load(ROOT / "freeze.json")
    for name, expected in fr["files"].items():
        require(input_hash(name) == expected, "registered " + name)
    require(input_hash("seal.json") == SEAL, "seal")
    receipt = load(ROOT / "seal.json")
    require(
        receipt["registration"] == REGISTRATION and receipt["reader"] == fr["reader"],
        "reader",
    )
    contents = {
        p.relative_to(ROOT / "sealed").as_posix(): sha(p.read_bytes())
        for p in (ROOT / "sealed").rglob("*")
        if p.is_file()
    }
    require(contents == receipt["files"], "sealed inventory")
    for name in ("manifest.json", "gold.json", "book04.py", "plates.py"):
        require(
            input_hash("holdout/" + name) == fr["inputs"]["holdout"][name],
            "reference " + name,
        )
    for label in ("open", "holdout"):
        for k in ("manifest.json", "gold.json"):
            require(input_hash(label + "/" + k) == fr["inputs"][label][k], "partition")
    cli = load(ROOT / "checks/cli.json")
    require(
        cli["stdout"] == cli["rust"] and cli["rows"] == 12 and cli["pages"] == 6, "cli"
    )
    old = load(ROOT / "checks/r4.json")
    require(
        (old["rows"], old["positions"], old["split"])
        == (197, 94, {"blind": 62, "dev": 32}),
        "R4",
    )
    history = load(ROOT / "checks/regression.json")
    require(
        len(history["operations"]) == 140 and history["versions"] == [3, 4, 3],
        "history",
    )
    for row in history["ocr"]:
        archived = fetch(ROOT / "checks/history", row["address"].split("#")[0])
        reopen(archived, [row], history["template"])
        require(
            row["decision"] != "automatic"
            and row["fields"]["model"]["value"] == "JIupa-24K",
            "ocr",
        )
    for p in ("dev", "sealed/1", "sealed/2", "controls/views", "checks/history"):
        store = ROOT / p
        for key in load(store / "index.json"):
            fetch(store, key)


def main():
    if not __debug__:
        raise SystemExit("optimized_interpreter")
    flags = sys.argv[1:]
    require(flags in ([], ["--publish"], ["--sums"]), "options")
    offline()
    verify_chain()
    out = products()
    for name, expected in out.items():
        p = ROOT / name
        if flags == ["--publish"]:
            p.write_bytes(
                gzip.compress(expected, mtime=0) if p.suffix == ".gz" else expected
            )
        raw = p.read_bytes()
        require(
            (gzip.decompress(raw) if p.suffix == ".gz" else raw) == expected,
            "derived " + name,
        )
    if flags != ["--publish"]:
        expected = listing()
        if flags == ["--sums"]:
            (ROOT / "SHA256SUMS").write_bytes(expected)
        require((ROOT / "SHA256SUMS").read_bytes() == expected, "archive")
    require(
        "extract" not in sys.modules and "adapters" not in sys.modules, "independence"
    )
    print("Verified WDA-04 archive and replay")
    for k, v in json.loads(out["metrics.json"])["paired"].items():
        print(k, v["decision"], v["unique_observations"], v["unique_versions"])


if __name__ == "__main__":
    main()
