"""One Logto OSS deployment, with a complete P0/P1/P2 accounting table."""

# ruff: noqa: E402
from collections import Counter
from importlib.metadata import version
from pathlib import Path
import json
import logging
import platform
import secrets
import sys
import time
import traceback

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "iam-02r"))
from study import (
    ReviewStack,
    Session,
    Trial,
    git,
    precheck,
    local,
    reason,
    ROOT,
    previous_plan,
    BASE,
    sha,
    now,
    D0,
    write,
    digest,
    LABEL,
    sources as prior,
)
from partners import bootstrap
from controls_s import exercise

PROFILE = json.loads((HERE / "profile.json").read_bytes())


def sources():
    files = [
        *HERE.glob("*.py"),
        HERE / "image.js",
        HERE / "upstream.json",
        HERE / "profile.json",
        HERE / "requirements.txt",
    ]
    return {
        **prior(),
        **{f.relative_to(ROOT).as_posix(): digest(f) for f in sorted(files)},
    }


def plan():
    return {**previous_plan("A5"), **dict.fromkeys(PROFILE["checks"], "S")}


def save(folder, m, results):
    rows = []
    for k, group in plan().items():
        if k in results:
            data = results[k]
        elif "blocker" in m:
            data = dict(verdict="BLOCKED", reason=m["blocker"])
        elif k in ("M03b", "M03c", "M10a", "M10b", "M13a", "M13b"):
            data = dict(verdict="NOT RUN", reason="static_registration_only")
        elif k in ("I01", "I02", "I03"):
            data = dict(verdict="NOT RUN", reason="no_external_idp")
        else:
            data = dict(verdict="NOT RUN", reason="outside_targeted_controls")
        rows.append(dict(id=k, profile=group, **data))
    write(folder / "cases.json", rows)
    m.update(
        counts={
            group: dict(
                Counter(row["verdict"] for row in rows if row["profile"] == group)
            )
            for group in sorted(set(plan().values()))
        },
        evidence=dict(path="cases.json", sha256=digest(folder / "cases.json")),
        finished_utc=now(),
    )
    write(folder / "manifest.json", m)
    print(m["status"], m["counts"], m["cleanup"], flush=True)


def main():
    logging.disable(logging.CRITICAL)
    precheck()
    inputs = sources()
    if git("status", "--porcelain", "--", *inputs):
        raise RuntimeError("uncommitted_inputs")
    commit = git("log", "-1", "--format=%H", "--", *inputs)
    require_versions = {
        p.split("==")[0]: p.split("==")[1]
        for p in (HERE / "requirements.txt").read_text().splitlines()
        if p
    }
    if not all(version(k) == v for k, v in require_versions.items()):
        raise RuntimeError("dependency_drift")
    local()
    lab = ReviewStack(PROFILE["product"])
    lab.run_id = "iam02s-a5-" + secrets.token_hex(5)
    lab.labels[LABEL] = lab.run_id
    folder = ROOT / "runs" / lab.run_id
    folder.mkdir(exist_ok=False)
    m = dict(
        run_id=lab.run_id,
        arm="A5",
        stage="IAM-02S",
        profile=PROFILE["revision"],
        baseline=PROFILE["base"],
        harness_commit=commit,
        inputs=inputs,
        hash="SHA-256, LF",
        fixture_sha256=sha(json.dumps(D0, sort_keys=True).encode()),
        started_utc=now(),
        host=lab.host,
        budget=BASE["bounds"],
        python=platform.python_version(),
        tools=require_versions,
        mcp=PROFILE["mcp"],
        images=lab.images,
        observations=lab.observed,
        status="BLOCKED",
        cleanup="INCOMPLETE",
        command="python iam-02s/security.py",
    )
    started = time.monotonic()
    print(lab.run_id, flush=True)
    stage = "stack"
    try:
        lab.configure()
        lab.start()
        m.update(containers=lab.containers, owned=lab.owned)
        stage = "discovery"
        md = lab.ready(lab.discovery, 900)
        m["ready_s"] = round(time.monotonic() - started, 2)
        print("ready", m["ready_s"], flush=True)
        stage = "provision"
        with Session(lab, md) as s:
            trial = Trial(s)
            try:
                bootstrap(s)
                lab.clients_ready(trial)
                stage = "controls"
                exercise(trial, HERE, PROFILE)
            finally:
                trial.client.http.close()
        if (
            sources() != inputs
            or set(lab.results) - set(plan())
            or set(PROFILE["checks"]) - set(lab.results)
        ):
            raise RuntimeError("study_drift")
        m["status"] = "EXECUTED"
    except Exception as exc:
        m["blocker"] = stage + "_" + reason(exc)
        print(
            m["blocker"],
            [
                (Path(f.filename).name, f.lineno)
                for f in traceback.extract_tb(exc.__traceback__)[-5:]
            ],
            flush=True,
        )
    finally:
        m["ended_utc"] = now()
        try:
            lab.stop()
            m["cleanup"] = "verified"
        finally:
            m["elapsed_s"] = round(time.monotonic() - started, 2)
            save(folder, m, lab.results)
    return 0 if m["status"] == "EXECUTED" else 2


if __name__ == "__main__":
    raise SystemExit(main())
