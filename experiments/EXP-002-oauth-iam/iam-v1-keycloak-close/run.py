"""One-use EXP-002 D0 harness. No arbitrary provider, image, port, or execution command."""

import argparse
import logging
import secrets
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
QR = ROOT / "iam-v1-qualification-r"
sys.path.insert(0, str(QR))
import qualify as qr  # noqa: E402

lab = qr.lab
require = qr.require


def freeze(part, arm):
    s = qr.read(HERE / "SCOPE.json")
    for p, h in s["input_sha256_lf"].items():
        require(qr.digest(ROOT / p) == h, "prior_digest")
    files = ["run.py", "PLAN.md", "SCOPE.json"]
    if part == "K1":
        files += ["RETRY.md"]
    elif part == "K5":
        files += ["timing.py", "timing.json", "bootstrap.py", "K5-RETRY.md"]
    else:
        files += ["short.py", "assurance.py", "short.json"]
    if part != "K1":
        files += ["capacity.py", "CAPACITY.md"]
    paths = [HERE / f for f in files]
    rev = qr.frozen(arm, paths)
    return dict(
        code_commit=rev,
        freeze={p.relative_to(ROOT).as_posix(): qr.digest(p) for p in paths},
    )


def main(part):
    arm = qr.read(QR / "arms/A1-ON.json")
    frozen = freeze(part, arm)
    run_id = (
        "iamv1qr-a-" if part == "K1" else "iamv1kc-" + part.lower() + "-"
    ) + secrets.token_hex(5)
    directory = ROOT / "runs" / run_id
    directory.mkdir()
    print(run_id, flush=True)
    if part == "K1":
        log = qr.Log(directory)
    else:
        import capacity

        lab.preflight = capacity.inventory
        log = capacity.Measured(directory)
        arm["isolation"].update(
            host_free_min_gib=capacity.MINIMUM,
            host_runtime_reserve_gib=capacity.RESERVE,
            vhdx_growth_max_gib=capacity.MAX_GROWTH,
            guest_free_min_gib=24,
        )

    m = dict(
        stage="IAM-V1-KEYCLOAK-CLOSE",
        block=part,
        run_id=run_id,
        arm="A1-ON" if part != "K5" else "K5-DIAGNOSTIC",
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
    try:
        m["host"] = qr.preflight(arm)
        log.event("configure")
        qr.isolate()
        stack = qr.Stack(run_id)
        stack.configure()
        if part == "K1":
            from keycloak_checks import Decision as Driver

            m["supplement"] = {"unchanged_decision": True}
        elif part == "K5":
            import timing as adapter
        else:
            import short as adapter
        if part != "K1":
            m["supplement"] = adapter.configure(stack)
            Driver = adapter.Driver
        m["images"] = {**stack.images, "gateway": lab.IMAGES["proxy"]["image"]}
        require(
            m["images"]
            == {k: lab.IMAGES[v]["image"] for k, v in arm["images"].items()},
            "stack_images",
        )
        m["state"] = "FROZEN"
        lab.write(directory / "manifest.json", m)
        log.event("compose_start")
        if part == "K5":
            import bootstrap

            bootstrap.start(stack, log)
        else:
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
            try:
                driver.evaluate()
            finally:
                driver.cleanup()
        m["state"] = "EXECUTED"
    except qr.Stop as exc:
        m.update(state="MANDATORY FAIL", phase=log.phase, stop=str(exc))
    except Exception as exc:
        m.update(state="BLOCKED", phase=log.phase, error=qr.problem(exc))
        m["error"]["local_frames"] = [
            Path(f.filename).name + ":" + str(f.lineno)
            for f in traceback.extract_tb(exc.__traceback__)
            if Path(f.filename).parent == HERE
        ][-5:]
        if part == "K5" and stack and stack.started:
            try:
                import bootstrap

                m["startup_signals"] = bootstrap.diagnostics(stack)
            except Exception as detail:
                m["diagnostic_error"] = type(detail).__name__
        print(m["error"], flush=True)
    finally:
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
        m.update(end=lab.now(), elapsed_s=round(time.monotonic() - log.t0, 3))
        lab.write(directory / "manifest.json", m)
        print(m["state"], m.get("phase", "end"), m["cleanup"], flush=True)
    return m["state"] == "EXECUTED" and m["cleanup"].startswith("owned")


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("part", choices=("K1", "SHORT", "K5"))
    sys.exit(0 if main(parser.parse_args().part) else 1)
