"""Lock inputs before the first request. Worktree-independent LF for text only."""
from pathlib import Path
import json
import sys
from fixtures import HERE, digest

LOCK = HERE/"inputs.json"


def snapshot():
    paths = ["../wda-01/"+n for n in ("robots_policy.py", "test_robots_policy.py", "fixtures/sample.pdf",
             "fixtures/table.dat", "fixtures/update.dat", "fixtures/root.dat", "fixtures/row.dat",
             "results/wda-03.jsonl")]
    paths += ["../reports/WDA-02-plan.md", "../reports/WDA-00B-01-review.md", "Dockerfile", ".dockerignore",
              "requirements.in", "requirements.lock", "environment.json", "build.json", "PROTOCOL.md",
              "graph.json", "limits.json", "series.json", "check_boundary.py", "test_boundary.py",
              "test_protocol.py", "worker.py", "fixtures.py", "gate.py", "origin.py", "audit.py", "run.py",
              "launch.py", "freeze.py", "report.py", "verify.py"]
    hashes = {}
    for path in paths:
        b = (HERE/path).read_bytes()
        hashes[path] = digest(b if "/fixtures/" in path else b.replace(b"\r\n", b"\n"))
    return hashes


def check():
    expected = json.loads(LOCK.read_text())
    current = snapshot()
    assert expected == current, [k for k in expected if expected[k] != current.get(k)]


if __name__ == "__main__":
    if sys.argv[1:] == ["register"]:
        with LOCK.open("x", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(snapshot(), sort_keys=True, indent=2)+"\n")
    else:
        check()
        print("WDA-02 fixed inputs OK")
