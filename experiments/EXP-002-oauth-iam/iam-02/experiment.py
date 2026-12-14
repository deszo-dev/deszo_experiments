"""From EXP-002 use python iam-02/experiment.py A1. One fresh Compose project per invocation."""

from collections import Counter
import argparse
from importlib.metadata import version
import json
import platform
import subprocess
from pathlib import Path
import time
import traceback
from stack import PROFILE, ROOT, Session, Stack, local
from lab import UP, D0, now, sha, write, PROFILE as BASE
from run import precheck, inputs, digest
from probes import Trial, reason


def sources():
    files = [
        ROOT / "iam-01" / name
        for name in ("federation.py", "sessions.py", "followup.py")
    ]
    files.extend((ROOT / "iam-01r").glob("*.py"))
    files.append(ROOT / "iam-01r/profile.json")
    files.extend((ROOT / "iam-02").glob("*.py"))
    return {
        **inputs(),
        **{p.relative_to(ROOT).as_posix(): digest(p) for p in sorted(files)},
    }


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def plan(arm):
    groups = {"P2"} if arm == "A1x" else {"P0", "P1", "P2"}
    rows = {}
    for c in json.loads((ROOT / "iam-00/CASES.json").read_bytes())["cases"]:
        use = groups.intersection(c["profiles"])
        if use:
            assert len(use) == 1
            rows[c["id"]] = next(iter(use))
    assert Counter(rows.values()) == {key: PROFILE["case_count"][key] for key in groups}
    return rows


def execute(arm):
    precheck()
    local()
    cases = plan(arm)
    base = sources()
    if git("status", "--porcelain", "--", *base):
        raise RuntimeError("source_changes_commit_separately")
    commit = git("log", "-1", "--format=%H", "--", *base)
    lab = Stack(arm)
    folder = ROOT / "runs" / lab.run_id
    folder.mkdir(exist_ok=False, parents=True)
    m = dict(
        run_id=lab.run_id,
        started_utc=now(),
        arm=arm,
        stage="IAM-02 exploratory" if arm == "A1x" else "IAM-01R + IAM-02 exploratory",
        profile=PROFILE["revision"],
        mcp=PROFILE["protocol"],
        baseline=PROFILE["base_commit"],
        harness_commit=commit,
        inputs=base,
        hash="SHA-256, LF",
        fixture_sha256=sha(json.dumps(D0, sort_keys=True).encode()),
        host=lab.host,
        python=platform.python_version(),
        tools={
            k: version(k) for k in ("playwright", "requests", "PyJWT", "cryptography")
        },
        command="python iam-02/experiment.py " + arm,
        budget=BASE["bounds"],
        images=lab.images,
        configuration="iam-02/stack.py and iam-01r/profile.json",
        observations=lab.observed,
        cost=PROFILE["cost"],
        redaction=PROFILE["login"],
        status="BLOCKED",
        cleanup="INCOMPLETE",
    )
    print(lab.run_id, flush=True)
    start = time.monotonic()
    step = "configuration"
    try:
        lab.configure()
        step = "compose"
        lab.start()
        m.update(containers=lab.containers, owned=lab.owned)
        step = "oidc"
        md = lab.ready(lab.discovery, 540)
        step = "fixture"
        issuer = UP + "/realms/alpha"
        if (
            lab.ready(issuer + "/.well-known/openid-configuration", 320)["issuer"]
            != issuer
        ):
            raise RuntimeError("unexpected_fixture")
        m["ready_s"] = round(time.monotonic() - start, 2)
        print("ready", m["ready_s"], flush=True)
        step = "browser"
        with Session(lab, md) as session:
            trial = Trial(session)
            step = "clients"
            lab.clients_ready(trial)
            step = "checks"
            trial.exercise()
        if base != sources():
            raise RuntimeError("source_drift")
        m["status"] = "EXECUTED"
    except Exception as exc:
        m["blocker"] = step + "_" + reason(exc)
        print(
            m["blocker"],
            [
                (Path(f.filename).name, f.lineno)
                for f in traceback.extract_tb(exc.__traceback__)[-4:]
            ],
            flush=True,
        )
    finally:
        m["ended_utc"] = now()
        try:
            lab.stop()
            m["cleanup"] = "verified"
        finally:
            m["elapsed_s"] = round(time.monotonic() - start, 2)
            rows = []
            for case, profile in cases.items():
                default = dict(verdict="NOT RUN", reason="outside_targeted_repeat")
                if m.get("blocker"):
                    default = dict(verdict="BLOCKED", reason=m["blocker"])
                rows.append(
                    dict(id=case, profile=profile, **lab.results.get(case, default))
                )
            write(folder / "cases.json", rows)
            m.update(
                counts={
                    p: dict(Counter(r["verdict"] for r in rows if r["profile"] == p))
                    for p in sorted(set(cases.values()))
                },
                evidence={
                    "path": "cases.json",
                    "sha256": digest(folder / "cases.json"),
                },
                finished_utc=now(),
            )
            write(folder / "manifest.json", m)
            print(m["status"], m["counts"], m["cleanup"], flush=True)
    return 0 if m["status"] == "EXECUTED" else 2


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("arm", choices=PROFILE["arms"])
    raise SystemExit(execute(parser.parse_args().arm))
