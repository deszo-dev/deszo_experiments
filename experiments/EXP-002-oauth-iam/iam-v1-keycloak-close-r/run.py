"""Local D0 only, frozen profiles and separate run archives. No real clients."""

import argparse
import logging
import secrets
import sys
import time
import traceback
import threading
import _thread
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
K = ROOT / "iam-v1-keycloak-close"
Q = ROOT / "iam-v1-qualification-r"
sys.path.extend([str(Q), str(K)])
import qualify as qr  # noqa:E402
import capacity  # noqa:E402
from budget import Budget, CAPS, HOST, MIB  # noqa:E402

lab = qr.lab
require = qr.require
STAGE = "IAM-V1-KEYCLOAK-CLOSE-R"
PLAN = ROOT / "reports" / (STAGE + "-plan.md")
PROFILES = {"K1": "A1-ON", "CONFIRM": "CR-OPS", "MAIN": "CR-OPS", "KEYS": "CR-KEYS"}


def freeze(part, arm):
    scope = qr.read(HERE / "SCOPE.json")
    for item in scope["inputs"]:
        path = (HERE / item["path"]).resolve().relative_to(ROOT).as_posix()
        require(
            qr.git("rev-parse", scope["baseline_commit"] + ":./" + path)
            == item["git_blob"]
            == qr.git("hash-object", path),
            "scope_blob",
        )
    require(
        qr.git("hash-object", PLAN.as_posix())
        == "f482ce0c796be0e7730224ee3a56e420b7e0cb00",
        "plan",
    )
    extra = {
        "K1": ["REPLAY.md"],
        "CONFIRM": [
            "REPLAY.md",
            "CONFIRM.md",
            "operators.py",
            "matrix.py",
            "main_checks.py",
            "MAIN.md",
            "duration.py",
        ],
        "MAIN": [
            "operators.py",
            "matrix.py",
            "main_checks.py",
            "MAIN.md",
            "duration.py",
        ],
        "KEYS": ["operators.py", "keycycle.py", "KEYS.md"],
    }[part]
    files = [
        HERE / f for f in (["run.py", "budget.py", "SCOPE.json", "SERIES.md"] + extra)
    ]
    files.extend(
        [
            PLAN,
            Q / "qualify.py",
            Q / "keycloak_checks.py",
            Q / "arms/A1-ON.json",
            Q / "sources.json",
            Q / "images.json",
            K / "capacity.py",
            K / "bootstrap.py",
            K / "short.py",
            K / "assurance.py",
        ]
    )
    for f in files:
        if f.is_relative_to(K) or f.is_relative_to(Q):
            require(
                qr.git(
                    "rev-parse",
                    scope["baseline_commit"] + ":./" + f.relative_to(ROOT).as_posix(),
                )
                == qr.git("hash-object", str(f)),
                "historical_file",
            )
    return dict(
        code_commit=qr.frozen(arm, files),
        freeze={p.relative_to(ROOT).as_posix(): qr.digest(p) for p in files},
    )


class Meter(capacity.Measured):
    def __init__(self, directory, job):
        self.job = job
        super().__init__(directory)

    def event(self, phase, **kw):
        sample = self.job.sample()
        require(sample["peak_commit_bytes"] <= HOST * MIB, "job_peak")
        return super().event(phase, host_job=sample, **kw)


def observe(stack, log):
    base = stack.call
    endpoint = stack.issuer + "/protocol/openid-connect/token"
    lock = threading.Lock()

    def call(method, url, **kw):
        grant = (
            (kw.get("data") or {}).get("grant_type")
            if isinstance(kw.get("data"), dict)
            else None
        )
        phase = log.phase
        response = base(method, url, **kw)
        if (
            method == "POST"
            and url == endpoint
            and grant in ("authorization_code", "refresh_token")
        ):
            payload = response.json()
            ev = dict(
                http=response.status_code,
                grant=grant,
                at=bool(payload.get("access_token")),
                rt=bool(payload.get("refresh_token")),
                id_token_present=bool(payload.get("id_token")),
            )
            with lock:
                log.cases[phase].setdefault("wire_tokens", []).append(ev)
            if ev["http"] >= 400 and any(
                ev[k] for k in ("at", "rt", "id_token_present")
            ):
                raise qr.Stop("issuance_on_error")
        return response

    stack.call = call


def remaining_observer(driver, log):
    original = driver.read

    def read(c, *args, **kw):
        phase = log.phase
        key = "disconnect_" + c.name
        started = time.time()
        result = original(c, *args, **kw)
        if phase == key or phase == c.name + "_old_1_at_ack":
            log.cases[key].setdefault("at_samples", []).append(
                dict(
                    when="pending" if phase == key else "confirmed",
                    remaining_ms=round((c.identity.expires - started) * 1000),
                    http=result,
                )
            )
        return result

    driver.read = read


def main(part):
    job = Budget()
    arm = qr.read(Q / "arms/A1-ON.json")
    frozen = freeze(part, arm)
    run_id = (
        "iamv1qr-a-" if part in ("K1", "CONFIRM") else "iamv1cr-" + part.lower() + "-"
    ) + secrets.token_hex(5)
    directory = ROOT / "runs" / run_id
    directory.mkdir()
    print(run_id, flush=True)
    log = Meter(directory, job)
    qr.CFG["limits"]["container_caps"] = CAPS
    lab.preflight = capacity.inventory
    arm["isolation"].update(
        container_caps=CAPS,
        host_free_min_gib=capacity.MINIMUM,
        host_runtime_reserve_gib=capacity.RESERVE,
        guest_free_min_gib=24,
        vhdx_growth_max_gib=capacity.MAX_GROWTH,
        host_job_cpu=1,
        host_job_mib=HOST,
    )
    m = dict(
        stage=STAGE,
        block=part,
        run_id=run_id,
        arm=PROFILES[part],
        version=arm["version"],
        limits=arm["isolation"],
        python=sys.version.split()[0],
        start=lab.now(),
        state="STARTED",
        cleanup="not started",
        **frozen,
    )
    lab.write(directory / "manifest.json", m)
    stack = None
    timer = threading.Timer(1080, _thread.interrupt_main)
    timer.daemon = True
    timer.start()
    try:
        m["host"] = qr.preflight(arm)
        log.event("configure")
        qr.isolate()
        stack = qr.Stack(run_id)
        stack.configure()
        if part == "K1":
            from keycloak_checks import Decision as Driver

            m["supplement"] = {
                "unchanged_decision": True,
                "role": "independent review agent, separate context, same workstation",
            }
        else:
            if part in ("MAIN", "CONFIRM"):
                import main_checks as adapter
            else:
                import keycycle as adapter
            m["supplement"] = adapter.configure(stack)
            if part == "CONFIRM":
                from keycloak_checks import Decision as Driver

                m["role"] = "author confirmation, same CR-OPS import as MAIN"
            else:
                Driver = adapter.Driver
        observe(stack, log)
        m["images"] = {**stack.images, "gateway": lab.IMAGES["proxy"]["image"]}
        require(
            m["images"]
            == {k: lab.IMAGES[v]["image"] for k, v in arm["images"].items()},
            "stack_images",
        )
        m["state"] = "FROZEN"
        lab.write(directory / "manifest.json", m)
        log.event("compose_start")
        stack.start()
        qr.audit(stack, arm, m)
        log.event("readiness")
        stack.ready(lab.UP + "/realms/alpha" + qr.DISCOVERY, 420)
        md = stack.ready(stack.issuer + qr.DISCOVERY, 420)
        m["ready_s"] = round(time.monotonic() - log.t0, 3)
        log.event("browser")
        with qr.Browser(stack, md) as s:
            m["browser"] = stack.observed["browser"]
            driver = Driver(s, log, qr.Stop)
            if part in ("K1", "CONFIRM"):
                remaining_observer(driver, log)
            try:
                driver.evaluate()
            finally:
                driver.cleanup()
        m["state"] = "EXECUTED"
    except qr.Stop as exc:
        m.update(state="MANDATORY FAIL", phase=log.phase, stop=str(exc))
    except (Exception, KeyboardInterrupt) as exc:
        m.update(state="BLOCKED", phase=log.phase, error=qr.problem(exc))
        m["error"]["local_frames"] = [
            Path(f.filename).name + ":" + str(f.lineno)
            for f in traceback.extract_tb(exc.__traceback__)
            if Path(f.filename).parent == HERE
        ][-5:]
        if stack and stack.started:
            try:
                import bootstrap

                m["startup_signals"] = bootstrap.diagnostics(stack)
            except Exception as detail:
                m["diagnostic_error"] = type(detail).__name__
        print(m["error"], flush=True)
    finally:
        timer.cancel()
        if stack and "ui" in stack.observed:
            log.cases["ui"] = stack.observed["ui"]
        log.save()
        m["cases_sha256"] = qr.digest(directory / "cases.json")
        if stack:
            try:
                m["owned"] = stack.owned or {
                    k: stack.list_owned(k) for k in ("container", "network", "volume")
                }
                stack.stop()
                m["remaining"] = {
                    k: len(stack.list_owned(k))
                    for k in ("container", "network", "volume")
                }
                require(
                    not stack.path.exists() and not any(m["remaining"].values()),
                    "cleanup",
                )
                m["cleanup"] = "owned ephemeral resources and temp files removed"
            except Exception as e:
                m.update(cleanup="incomplete", cleanup_error=qr.problem(e))
        m["host_job"] = job.sample()
        m.update(end=lab.now(), elapsed_s=round(time.monotonic() - log.t0, 3))
        lab.write(directory / "manifest.json", m)
        print(m["state"], m.get("phase", "end"), m["cleanup"], flush=True)
    return m["state"] == "EXECUTED" and m["cleanup"].startswith("owned")


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("part", choices=tuple(PROFILES))
    sys.exit(0 if main(parser.parse_args().part) else 1)
