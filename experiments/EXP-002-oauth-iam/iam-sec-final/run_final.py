"""Single local D0 deployment for the grant and revocation contract, without P0/P1/P2 promotion."""
# ruff: noqa: E402

from importlib.metadata import version
import json
import logging
from pathlib import Path
import platform
import secrets
import sqlite3
import sys
import time
import traceback

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "iam-02s"))
from security import (
    ReviewStack,
    Session,
    Trial,
    git,
    precheck,
    local,
    reason,
    ROOT,
    BASE,
    now,
    write,
    digest,
    LABEL,
    bootstrap,
    sources as previous,
)
from contract import exercise

SPEC = json.loads((HERE / "profile.json").read_bytes())


def sources():
    files = [
        *HERE.glob("*.py"),
        HERE / "profile.json",
        ROOT / "reports/IAM-DECISION.md",
    ]
    return {
        **previous(),
        **{p.relative_to(ROOT).as_posix(): digest(p) for p in sorted(files)},
    }


def dependencies():
    return dict(
        line.split("==")
        for line in (ROOT / "iam-02s/requirements.txt").read_text().splitlines()
        if line
    )


def main():
    logging.disable(logging.CRITICAL)
    precheck()
    inputs = sources()
    if git("status", "--porcelain", "--", *inputs):
        raise RuntimeError("uncommitted_inputs")
    commit = git("log", "-1", "--format=%H", "--", *inputs)
    if not all(version(k) == v for k, v in dependencies().items()):
        raise RuntimeError("dependency_drift")
    local()
    lab = ReviewStack("A5")
    lab.run_id = "iamfinal-a5-" + secrets.token_hex(5)
    lab.labels[LABEL] = lab.run_id
    folder = ROOT / "runs" / lab.run_id
    folder.mkdir(exist_ok=False)
    m = dict(
        run_id=lab.run_id,
        arm=SPEC["arm"],
        stage=SPEC["stage"],
        profile=SPEC["version"],
        baseline=SPEC["reviewed_commit"],
        harness_commit=commit,
        inputs=inputs,
        hash="SHA-256, LF",
        started_utc=now(),
        host=lab.host,
        budget=BASE["bounds"],
        python=platform.python_version(),
        sqlite=sqlite3.sqlite_version,
        tools=dependencies(),
        images=lab.images,
        observations=lab.observed,
        status="BLOCKED",
        cleanup="INCOMPLETE",
        command="python iam-sec-final/run_final.py",
    )
    start = time.monotonic()
    print(lab.run_id, flush=True)
    stage = "configure"
    db = lab.path / "approved.sqlite"
    try:
        lab.configure()
        stage = "start"
        lab.start()
        m.update(containers=lab.containers, owned=lab.owned)
        stage = "ready"
        md = lab.ready(lab.discovery, 900)
        m["ready_s"] = round(time.monotonic() - start, 3)
        print("ready", m["ready_s"], flush=True)
        stage = "provision"
        with Session(lab, md) as session:
            t = Trial(session)
            try:
                bootstrap(session)
                lab.clients_ready(t)
                stage = "contract"
                exercise(t, db)
            finally:
                t.client.http.close()
        if list(lab.results) != SPEC["methods"] or inputs != sources():
            raise RuntimeError("study_drift")
        m["status"] = "EXECUTED"
    except Exception as exc:
        m["blocker"] = stage + "_" + reason(exc)
        print(
            m["blocker"],
            [
                (Path(x.filename).name, x.lineno)
                for x in traceback.extract_tb(exc.__traceback__)[-5:]
            ],
            flush=True,
        )
    finally:
        m["ended_utc"] = now()
        try:
            lab.stop()
            if db.exists():
                raise RuntimeError("temporary_database")
            m["cleanup"] = "verified"
        finally:
            m["finished_utc"] = now()
            m["elapsed_s"] = round(time.monotonic() - start, 3)
            rows = [
                dict(
                    id=k,
                    **lab.results.get(
                        k, dict(verdict="BLOCKED", reason=m.get("blocker", "missing"))
                    ),
                )
                for k in SPEC["methods"]
            ]
            write(folder / "cases.json", rows)
            m["evidence"] = dict(
                path="cases.json", sha256=digest(folder / "cases.json")
            )
            write(folder / "manifest.json", m)
            print(m["status"], m["cleanup"], flush=True)
    return 0 if m["status"] == "EXECUTED" else 2


if __name__ == "__main__":
    raise SystemExit(main())
