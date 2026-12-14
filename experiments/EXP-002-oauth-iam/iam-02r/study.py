"""Run one isolated IAM-02R arm from EXP-002."""

# ruff: noqa: E402
import argparse
from collections import Counter
from importlib.metadata import version
import json
from pathlib import Path
import platform
import secrets
import sys
import time
import traceback

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "iam-02"))
from experiment import (
    ROOT,
    PROFILE as PREV,
    git,
    plan as previous_plan,
    sources as previous_sources,
)
from stack import Stack, Session, configure, local, setup_rauthy
from run import precheck, digest
from lab import LABEL, UP, now, write, sha, D0, PROFILE as BASE
from probes import Trial, reason
from measures import measure

PROFILE = json.loads((HERE / "profile.json").read_bytes())


def sources():
    files = [HERE / "profile.json", *sorted(HERE.glob("*.py"))]
    return {
        **previous_sources(),
        **{p.relative_to(ROOT).as_posix(): digest(p) for p in files},
    }


def plan(arm):
    cases = {}
    if arm == "A1x":
        cases = {k: p for k, p in previous_plan("A1").items() if p in ("P0", "P1")}
    return {
        **cases,
        **dict.fromkeys(PROFILE["common"] + PROFILE["unique"][arm], "followup"),
    }


class ReviewStack(Stack):
    def __init__(self, arm):
        super().__init__(arm)
        self.run_id = "iam02r-" + arm.lower() + "-" + secrets.token_hex(5)
        self.labels[LABEL] = self.run_id

    def compose(self, *args, **opts):
        opts["timeout"] = max(opts.get("timeout", 0), 360)
        return super().compose(*args, **opts)

    def configure(self):
        if self.arm == "A1":
            super().configure()
        else:
            configure(self)
            if self.arm == "A6":
                setup_rauthy(self)
            else:
                self.stack["networks"]["lab"]["ipam"] = {
                    "config": [{"subnet": "172.30.231.0/28"}]
                }
                env = self.stack["services"]["app"].get("environment", {})
                self.observed["network_exceptions_supplied"] = any(
                    "SSRF" in k for k in env
                )
                if self.observed["network_exceptions_supplied"]:
                    raise RuntimeError("unexpected_network_configuration")
        self.observed["local_upstream"] = self.has_idp


def archive(folder, lab, m):
    rows = []
    for key, p in plan(lab.product).items():
        fallback = dict(verdict="NOT RUN", reason="outside_targeted_repeat")
        if "blocker" in m:
            fallback = dict(verdict="BLOCKED", reason=m["blocker"])
        elif p == "followup" and key not in lab.results:
            raise RuntimeError("missing_followup_" + key)
        rows.append(dict(id=key, profile=p, **lab.results.get(key, fallback)))
    write(folder / "cases.json", rows)
    m.update(
        counts={
            p: dict(Counter(r["verdict"] for r in rows if r["profile"] == p))
            for p in sorted(set(plan(lab.product).values()))
        },
        evidence=dict(path="cases.json", sha256=digest(folder / "cases.json")),
        finished_utc=now(),
    )
    write(folder / "manifest.json", m)
    print(m["status"], m["counts"], m["cleanup"], flush=True)


def execute(arm):
    precheck()
    local()
    base = sources()
    if git("status", "--porcelain", "--", *base):
        raise RuntimeError("commit_inputs_first")
    commit = git("log", "-1", "--format=%H", "--", *base)
    lab = ReviewStack(arm)
    folder = ROOT / "runs" / lab.run_id
    folder.mkdir(parents=True, exist_ok=False)
    m = dict(
        run_id=lab.run_id,
        arm=arm,
        started_utc=now(),
        stage="IAM-02R exploratory",
        profile=PROFILE["revision"],
        baseline=PROFILE["base_commit"],
        mcp=PREV["protocol"],
        harness_commit=commit,
        inputs=base,
        hash="SHA-256, LF",
        fixture_sha256=sha(json.dumps(D0, sort_keys=True).encode()),
        host=lab.host,
        python=platform.python_version(),
        tools={
            k: version(k) for k in ("playwright", "requests", "PyJWT", "cryptography")
        },
        command="python iam-02r/study.py " + arm,
        budget=BASE["bounds"],
        images=lab.images,
        configuration=PROFILE["registration"][arm],
        observations=lab.observed,
        redaction=PREV["login"],
        status="BLOCKED",
        cleanup="INCOMPLETE",
    )
    print(lab.run_id, flush=True)
    started = time.monotonic()
    step = "configure"
    try:
        lab.configure()
        step = "compose"
        lab.start()
        m.update(containers=lab.containers, owned=lab.owned)
        step = "oidc"
        md = lab.ready(lab.discovery, 900)
        if lab.has_idp:
            iss = UP + "/realms/alpha"
            if (
                lab.ready(iss + "/.well-known/openid-configuration", 420)["issuer"]
                != iss
            ):
                raise RuntimeError("wrong_fixture")
        m["ready_s"] = round(time.monotonic() - started, 2)
        print("ready", m["ready_s"], flush=True)
        step = "browser"
        with Session(lab, md) as s:
            t = Trial(s)
            try:
                step = "clients"
                if arm == "A5":
                    from partners import bootstrap

                    bootstrap(s)
                lab.clients_ready(t)
                step = "sample"
                measure(t)
            finally:
                t.client.http.close()
        if base != sources() or set(lab.results) - set(plan(arm)):
            raise RuntimeError("unexpected_drift")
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
            m["elapsed_s"] = round(time.monotonic() - started, 2)
            archive(folder, lab, m)
    return 0 if m["status"] == "EXECUTED" else 2


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("arm", choices=PROFILE["arms"])
    raise SystemExit(execute(parser.parse_args().arm))
