"""Publish aggregate evidence with the pinned archive and input provenance."""

from functools import lru_cache
from pathlib import Path
import subprocess

from jsonschema import Draft202012Validator, FormatChecker
from common import (
    KG,
    ROOT,
    PLAN,
    PRIVATE,
    sha,
    digest,
    save,
    create,
    require,
    git,
    read,
    now,
)


@lru_cache
def schema(name):
    definition = read(KG / "schemas" / (name + ".json"))
    Draft202012Validator.check_schema(definition)
    return Draft202012Validator(definition, format_checker=FormatChecker())


def validate(row):
    name = row["schema"].split("/")[0]
    errors = list(schema(name).iter_errors(row))
    require(not errors, f"{name} schema at " + str([list(e.path) for e in errors][:5]))
    return row


def sources(commit, paths):
    # Batch the object reads. Hash file content at the run's revision, not at HEAD.
    rows = git("ls-tree", "-r", commit, "--", *paths).splitlines()
    refs = {}
    for row in rows:
        header, name = row.split("\t", 1)
        mode, kind, oid = header.split()
        require(kind == "blob" and mode in ("100644", "100755"), "unexpected input")
        refs[name] = oid
    raw = subprocess.check_output(
        ["git", "cat-file", "--batch"],
        input="".join(x + "\n" for x in refs.values()).encode(),
        cwd=ROOT,
    )
    results = {}
    offset = 0
    for name, oid in refs.items():
        end = raw.index(b"\n", offset)
        obj, kind, length = raw[offset:end].decode().split()
        require(obj == oid and kind == "blob", "bad git object")
        offset = end + 1 + int(length)
        require(raw[offset : offset + 1] == b"\n", "truncated git object")
        results[name] = sha(raw[end + 1 : offset])
        offset += 1
    require(offset == len(raw), "trailing bytes")
    return results


def checked_revision(paths, revision=None):
    actual = revision or git("rev-parse", "HEAD")
    require(
        not git("status", "--porcelain", "--untracked-files=all", "--", *paths),
        "uncommitted input",
    )
    require(not git("diff", "--name-only", actual, "--", *paths), "run source drift")
    return actual


def protocol():
    frozen = read(KG / "plan.json")["base"]["protocol_sha256"]
    require(
        sha((ROOT / "PROTOCOL.md").read_bytes().replace(b"\r\n", b"\n")) == frozen,
        "frozen protocol",
    )
    return frozen


def publish(
    phase,
    run,
    status,
    started,
    inputs,
    outputs,
    *,
    commit=None,
    paths=(),
    snapshots=(None, None),
    candidate=None,
    requirements=None,
    receipts=None,
    actual=None,
    decisions=None,
    errors=None,
    cleanup="offline",
    live=False,
):
    key = run.split("-")[-1]
    dest = ROOT / "runs" / ("exp001-kg07-" + phase.lower() + "-" + key)
    revision = commit or git("rev-parse", "HEAD")
    paths = list(paths) or [
        "kg-07/harness",
        "kg-07/schemas",
        "kg-07/plan-v1.json",
        "kg-07/tasks.json",
        "kg-07/reference.json",
        "kg-07/controls.rs",
        "agent-search-exec-program",
    ]
    checked_revision(paths, revision)
    files = sources(revision, paths)
    require(files and not dest.exists(), "no sources or reused run")
    live_plan = PLAN["live_approval"]
    c = PLAN["cohort"]
    entry = validate(
        dict(
            schema="RunManifest/1",
            experiment="EXP-001",
            phase="KG-07" + phase,
            run=run,
            protocol="0.1.0",
            protocol_sha256=protocol(),
            addendum="KG-07/0.1.0",
            commit=revision,
            dirty=False,
            archive=dict(
                protocol_epoch=c["archive_epoch"], data_revision=c["archive_revision"]
            ),
            code_sha256=digest(files),
            input_sha256=digest(inputs),
            inputs=inputs,
            output_sha256=digest(outputs),
            candidate_set=candidate,
            requirements=requirements,
            versions=dict(
                ontology="O_seed/1", rules="R@2", policy="P1/0.1.0", acl="kg07:private"
            ),
            initial_snapshot=snapshots[0],
            final_snapshot=snapshots[1],
            providers=(
                {
                    k: live_plan[k]
                    for k in ("search_providers", "fetch_providers", "llm_models")
                }
                if live
                else {"external": False}
            ),
            receipts=receipts or {},
            budget=live_plan if live else {"paid": False, "max_total_cost": 0},
            actual_cost=actual or {"currency": "RUB", "paid_api": 0, "labour": None},
            status=status,
            started_utc=started,
            ended_utc=now(),
            decisions=decisions or {},
            errors=errors or [],
            cleanup=cleanup,
            sources=files,
            source_paths=paths,
        )
    )
    work = PRIVATE / ("publish-" + phase + "-" + key)
    require(not work.exists(), "staging exists")
    save(work / "run.json", entry)
    for name, content in outputs.items():
        require(name == Path(name).name and name.endswith(".json"), "artifact name")
        save(work / name, content)
    create(
        work / "SHA256SUMS",
        "".join(
            f"{sha(f.read_bytes())}  {f.name}\n"
            for f in sorted(work.iterdir(), key=lambda x: x.name)
        ).encode(),
    )
    verify(work)
    work.rename(dest)
    print(dest.name, status, flush=True)
    return dest


def verify(folder):
    paths = sorted(folder.iterdir(), key=lambda x: x.name)
    require(
        all(p.is_file() and not p.is_symlink() for p in paths),
        "unexpected artifact type",
    )
    checks = [
        f"{sha(f.read_bytes())}  {f.name}" for f in paths if f.name != "SHA256SUMS"
    ]
    require(
        sorted((folder / "SHA256SUMS").read_text().splitlines()) == sorted(checks),
        "checksums",
    )
    m = validate(read(folder / "run.json"))
    require(m["protocol_sha256"] == protocol() and not m["dirty"], "unfrozen run")
    require(
        m["sources"] == sources(m["commit"], m["source_paths"])
        and m["code_sha256"] == digest(m["sources"]),
        "git provenance",
    )
    require(
        m["input_sha256"] == digest(m["inputs"])
        and m["output_sha256"]
        == digest(
            {p.name: read(p) for p in paths if p.name not in ("run.json", "SHA256SUMS")}
        ),
        "run binding",
    )
    return m


if __name__ == "__main__":
    import sys

    for folder in sys.argv[1:]:
        print(folder, verify(Path(folder))["status"])
