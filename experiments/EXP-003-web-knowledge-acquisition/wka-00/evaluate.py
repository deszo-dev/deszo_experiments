"""Two explicit offline passes. No Codex, network request or implicit download."""
import argparse
from pathlib import Path
import sys
import tempfile
import shutil
import subprocess
from common import ROOT, LOCAL, read, save, sha, canonical
from checks import answer, replay, compare


def a_only(path, task):
    # This path also works with just three .py files, the schema and the two outputs.
    events = read(path / "events.json")
    result = (path / "answer.json").read_bytes()
    rows = answer(result.decode(), task)
    assessment = replay(events, rows)
    assessment["answer_sha256"] = sha(result)
    save(path / "a.json", assessment)


def independent(path, run):
    with tempfile.TemporaryDirectory(prefix="wka-offline-") as temp:
        d = Path(temp)
        for name in ("evaluate.py", "checks.py", "common.py", "result.schema.json"):
            shutil.copyfile(ROOT / name, d / name)
        for name in ("answer.json", "events.json"):
            shutil.copyfile(path / name, d / name)
        subprocess.run([sys.executable, "-B", "evaluate.py", "--isolated", run["task"]],
                       cwd=d, check=True)
        shutil.copyfile(d / "a.json", path / "a.json")


def reference(path, run):
    first = read(path / "a.json")
    doc = run["doc"]
    data = (path / "answer.json").read_bytes()
    if first["answer_sha256"] != sha(data) or run["result"] != sha(data):
        raise ValueError("answer changed")
    if first["journal_sha256"] != sha(canonical(read(path / "events.json"))):
        raise ValueError("journal changed")
    if run["sha256"]["sources.json"] != sha((ROOT / "sources.json").read_bytes()):
        raise ValueError("reference manifest changed")
    rows = answer(data.decode(), run["task"])
    result = {}
    if doc in ("H", "P"):
        src = read(ROOT / "sources.json")[doc]
        original = LOCAL / "ref" / ("H.html" if doc == "H" else "P.pdf")
        if sha(original.read_bytes()) != src["sha256"]:
            raise ValueError("source changed")
        result = compare(src, (LOCAL / "ref" / f"{doc}.txt").read_bytes(), rows)
    save(path / "reference.json", dict(comparison=result, controls={
        k: r["status"] for k, r in rows.items() if k in ("HX", "N") or run["id"] == "T1"}))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--isolated", choices=["H", "P", "N", "search"])
    ap.add_argument("--pass", choices=("a", "reference"), dest="phase")
    args = ap.parse_args()
    if args.isolated:
        return a_only(Path.cwd(), args.isolated)
    if not args.phase:
        ap.error("choose --pass a or --pass reference")
    for path in sorted((LOCAL / "runs").iterdir()):
        run = read(path / "run.json")
        if run["reason"] == "completed":
            if args.phase == "a":
                independent(path, run)
            else:
                reference(path, run)
            print(path.name, args.phase, "checked")


if __name__ == "__main__":
    main()
