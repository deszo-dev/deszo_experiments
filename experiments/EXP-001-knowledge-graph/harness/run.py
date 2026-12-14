"""Build and run the offline D0 correctness suite. No benchmarking mode."""

import argparse
import json
import platform
import subprocess
import sys
import tomllib
import uuid
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fixtures.generate import ROOT, encode, generate, sha
from harness import isolated, adversarial
from harness.check import digest, require, verify
from harness.negative_controls import check_tampering


def save(path, value):
    path.write_text(
        json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf8",
        newline="\n",
    )


def sources():
    files = [
        ROOT / f
        for f in (
            "Cargo.toml",
            "Cargo.lock",
            "fixtures/generate.py",
            "fixtures/adversarial.py",
            "fixtures/manifest.json",
            "harness/requirements.txt",
        )
    ]
    for pattern in [
        "harness/*.py",
        "harness/src/*.rs",
        "adapters/postgres/*.sql",
        "adapters/property/*.rs",
        "adapters/property/*.java",
        "schemas/*.json",
    ]:
        files.extend(ROOT.glob(pattern))
    return {
        file.relative_to(ROOT).as_posix(): sha(
            file.read_bytes().replace(b"\r\n", b"\n")
        )
        for file in files
    }


def dependencies(lock=ROOT / "Cargo.lock", vendor=isolated.VENDOR):
    for package in tomllib.loads(lock.read_text(encoding="utf8"))["package"]:
        if "checksum" not in package:
            continue
        name, release = package["name"], package["version"]
        folder = vendor / f"{name}-{release}"
        require(
            json.loads((folder / ".cargo-checksum.json").read_bytes())["package"]
            == package["checksum"],
            "crate checksum",
        )
        info = tomllib.loads((folder / "Cargo.toml").read_text(encoding="utf8"))[
            "package"
        ]
        yield "\t".join([name, release, info["license"]])


def collect(raw, data, gold, out, meta):
    doc = json.loads(raw.read_bytes())
    summary, cases = verify(doc, data, gold)
    save(out / "summary.json", summary)
    (out / "cases.jsonl").write_bytes(b"".join(encode(c) + b"\n" for c in cases))
    require(not summary["failures"], f"See {out}/summary.json")
    meta["rejected_mutations"] = check_tampering(doc, data, gold)
    meta["raw_sha256"] = sha(raw.read_bytes())
    meta["answers_sha256"] = digest(doc["answers"])
    meta["postgres"] = doc["diagnostics"]["postgres"]
    require(
        meta["postgres"]["version"].startswith(
            "PostgreSQL " + isolated.PINS["postgres"]["version"] + " "
        ),
        "PostgreSQL version",
    )
    observed = meta["postgres"]["config"] | {
        "locale": meta["postgres"]["locale"],
        "encoding": meta["postgres"]["config"]["server_encoding"],
    }
    require(
        all(observed[k] == str(v) for k, v in isolated.ENV["postgres"].items()),
        "PostgreSQL config",
    )
    save(out / "plans.json", doc["diagnostics"]["plans"])
    save(
        out / "storage.json",
        {"operations": doc["operations"], "roundtrip": doc["roundtrip"]},
    )
    examples = {}
    for arm, answers in doc["answers"].items():
        for g, a in zip(gold, answers, strict=True):
            if (
                arm == "B1"
                and g["case"]
                in {"T03", "T14", "T33", "T45", "T46", "T49", "E45", "E63", "E64"}
            ) or g["case"] in {"E57", "E58"}:
                examples["/".join([arm, g["case"], g["step"]])] = a
    save(out / "examples.json", examples)
    for arm, metrics in summary["metrics_vs_common_gold"].items():
        print(
            arm,
            *(
                f"{name}={v['x']}/{v['n']}"
                for name, v in metrics.items()
                if name != "confusion"
            ),
        )
    print(
        "OK",
        summary["roundtrip_records"],
        "records,",
        summary["replayed_per_arm"],
        "K1 replays per arm,",
        summary["shared_operations"],
        "shared operations,",
        meta["rejected_mutations"],
        "rejected mutations",
    )


def run(record):
    run_id = "exp001-kg01-" + uuid.uuid4().hex[:12]
    work = ROOT / "runs/local" / run_id
    work.mkdir(parents=True)
    out = ROOT / "runs" / run_id if record else work / "report"
    out.mkdir()
    print(run_id, flush=True)
    meta = {
        "run": run_id,
        "started_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "commit": isolated.output("git", "rev-parse", "HEAD"),
        "sources": sources(),
        "python": platform.python_version(),
        "jsonschema": version("jsonschema"),
        "mode": "D0 correctness",
        "benchmark": "NOT RUN",
        "space": {},
    }
    try:
        subprocess.run([sys.executable, "kg-00/verify.py"], cwd=ROOT, check=True)
        data, gold, manifest = generate()
        meta["dataset"] = manifest["files"]
        meta.update(isolated.host())
        space = meta["space"]
        space["before"] = isolated.resources()
        isolated.check_space(space["before"], space["before"])
        isolated.build(run_id)
        meta["binary_sha256"] = sha(isolated.BINARY.read_bytes())
        (out / "crates.tsv").write_text(
            "\n".join(["crate\tversion\tlicense", *dependencies()]) + "\n",
            encoding="utf8",
            newline="\n",
        )
        space["built"] = isolated.resources()
        isolated.check_space(space["before"], space["built"])
        raw = work / "raw.json"
        isolated.execute(run_id, raw, space)
        space["after"] = isolated.resources()
        isolated.check_space(space["before"], space["after"])
        require(sources() == meta["sources"], "sources changed during the run")
        collect(raw, data, gold, out, meta)
        meta["adversarial"] = adversarial.run(run_id, work, out)
        require(sources() == meta["sources"], "sources changed during adversarial run")
        meta["status"] = "PASS"
    except BaseException as exc:
        meta.update(status="FAILED", error=str(exc))
        raise
    finally:
        save(out / "run.json", meta)
        checks = [f"{sha(f.read_bytes())}  {f.name}" for f in sorted(out.iterdir())]
        (out / "SHA256SUMS").write_text(
            "\n".join(checks) + "\n", encoding="utf8", newline="\n"
        )
        print(out.relative_to(ROOT))
    return run_id


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--record",
        action="store_true",
        help="write compact outputs outside ignored runs/local",
    )
    run(parser.parse_args().record)
