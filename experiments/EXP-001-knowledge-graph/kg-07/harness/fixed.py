"""Recheck KG-07E after the two observed failures, preserving the original reports."""

import runpy
import sys
from common import KG, ROOT, now, read, require, sha, git
from record import publish

sys.path.insert(0, str(ROOT))
from fixtures import generate, integrity  # noqa: E402
from harness import isolated as env, kg05b_stack, run, kg05_review  # noqa: E402


def capacity():
    # Use the existing Desktop df probe also in KG-01 when WSL cannot reach the data disk.
    base = env.resources

    def resources(guest_stats=None):
        if guest_stats is not None or not env.WINDOWS:
            return base(guest_stats)
        return kg05b_stack.resources()

    env.resources = resources


def suite():
    start = now()
    commit = git("rev-parse", "HEAD")
    rid = run.run(False)
    folder = ROOT / "runs/local" / rid
    kg05_review.validate_checksums(folder / "report")
    previous = ROOT / "runs/exp001-kg01-6f457d159011"
    pairs = {}
    for name in ("summary.json", "examples.json", "adversarial.jsonl", "cases.jsonl"):
        hashes = [sha((p / name).read_bytes()) for p in (folder / "report", previous)]
        require(hashes[0] == hashes[1], name)
        pairs[name] = hashes[0]
    request = folder / "integrity.json"
    create_raw = generate.encode(integrity.build())
    request.write_bytes(create_raw)
    response = folder / "checked.json"
    space = {"before": env.resources()}
    env.execute(rid + "-integrity", response, space, request, mode="integrity")
    ref = read(ROOT / "runs/exp001-kg02-fdffcf6d5b35/run.json")["integrity"]
    body = read(response)
    require(
        len(body["writes"]) == 59 and not any(w["accepted"] for w in body["writes"]),
        "integrity",
    )
    require(
        sha(generate.encode(body)) == ref["B1"]["response_sha256"], "integrity parity"
    )
    require(
        body["before"] == body["after"] and body["private_write_denied"], "ACL parity"
    )
    result = dict(
        identical=pairs,
        rejected=59,
        response=sha(generate.encode(body)),
        space=space,
        binary=sha(env.BINARY.read_bytes()),
    )
    require(
        git("rev-parse", commit + ":./harness") == git("rev-parse", "HEAD:./harness"),
        "harness drift",
    )
    publish(
        "E",
        rid,
        "PASS_REGRESSION",
        start,
        {
            "input": sha(create_raw),
            "D0": read(ROOT / "fixtures/manifest.json")["files"],
        },
        {"regression.json": result},
        commit=commit,
        paths=[
            "kg-07/harness/fixed.py",
            "harness",
            "adapters/postgres",
            "fixtures/generate.py",
            "Cargo.toml",
            "Cargo.lock",
        ],
        decisions={"B1": 118, "integrity": 59},
        cleanup="disposable PostgreSQL containers and volumes closed",
    )


if __name__ == "__main__":
    capacity()
    if sys.argv[1:] == ["probe"]:
        sys.argv = [str(KG / "independent/probe.py")]
        runpy.run_path(sys.argv[0], run_name="__main__")
    elif sys.argv[1:] == ["suite"]:
        suite()
    else:
        raise SystemExit("probe | suite")
