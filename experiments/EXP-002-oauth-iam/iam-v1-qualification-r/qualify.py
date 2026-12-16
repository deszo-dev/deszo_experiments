"""Reproducible disposable D0 only. Never emit HTTP bodies or inputs to an exception."""

import argparse
import hashlib
import json
import logging
import re
import socket
import subprocess
import sys
import time
import traceback
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path
from secrets import token_hex

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
Q5 = ROOT / "iam-v1-qualification"
sys.path.insert(0, str(Q5))
from provider_v1 import Browser, Stack, CFG, DISCOVERY, isolate, lab
from checks import Incomplete, require

STAGE = "IAM-V1-QUALIFICATION-R"


def read(p):
    return json.loads(p.read_bytes())


def digest(p):
    return hashlib.sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT).decode().strip()


def frozen(arm, files):
    sources = read(HERE / "sources.json")
    for name, info in sources["inputs"].items():
        require(digest(ROOT / name) == info["sha256"], "frozen_input_changed")
    for line in (ROOT / "iam-02s/requirements.txt").read_text().splitlines():
        if "==" in line:
            name, v = line.split("==")
            require(version(name) == v, "python_distribution")
    if arm["track"] == "A":
        require(all(CFG[k] == v for k, v in arm["q5"].items()), "q5_mismatch")
    rev = git("rev-parse", "HEAD")
    for f in files:
        file = (HERE / f).relative_to(ROOT).as_posix()
        require(
            git("rev-parse", rev + ":./" + file) == git("hash-object", file),
            "unfrozen_code",
        )
    return rev


def preflight(arm):
    host = lab.preflight()
    host["engine_fingerprint"] = hashlib.sha256(
        lab.docker("info", "--format", "{{.ID}}").encode()
    ).hexdigest()[:16]
    require(
        not lab.docker("ps", "-aq", "--filter", "label=io.deszo.project=EXP-002"),
        "other_stack",
    )
    disk = subprocess.check_output(
        [
            "wsl.exe",
            "-d",
            "docker-desktop",
            "--exec",
            "df",
            "-k",
            "/mnt/docker-desktop-disk",
        ]
    )
    host["guest_free_kib"] = int(disk.splitlines()[-1].split()[3])
    require(host["guest_free_kib"] >= 24 * 1024**2, "guest_capacity")
    for port in arm["isolation"]["ports"]:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", port))
    lock = read(HERE / "images.json")["images"]
    for key in set(arm["images"].values()):
        v = lock[key]
        data = lab.docker(
            "image",
            "inspect",
            "--format",
            "{{.Id}} {{.Os}}/{{.Architecture}}",
            v["image"],
        )
        require(data == v["platform_digest"] + " linux/amd64", "platform_lock")
        lab.IMAGES[key] = v
    return host


def audit(stack, arm, m):
    caps = {}
    for name, r in stack.containers.items():
        cpu, mem = arm["isolation"]["container_caps"][name]
        require(
            abs(cpu - r["cpu"]) < 0.00001 and r["ram"] == mem * 1048576, "cap_mismatch"
        )
        ref = lab.IMAGES[arm["images"][name]]
        require(r["image_id"] == ref["platform_digest"], "image_id")
        config = json.loads(
            lab.docker("inspect", "--format", "{{json .HostConfig.LogConfig}}", r["id"])
        )
        require(
            config["Type"] == "local"
            and config["Config"].get("max-size") == "1m"
            and config["Config"].get("max-file") == "2",
            "log_bounds",
        )
        caps[name] = [r["cpu"], mem]
        if name != "gateway":
            networks = json.loads(
                lab.docker(
                    "inspect", "--format", "{{json .NetworkSettings.Networks}}", r["id"]
                )
            )
            require(set(networks) == {stack.run_id + "_lab"}, "non_lab_network")
    m["actual_caps"] = caps
    m["owned"] = stack.owned
    require(
        sum(cpu for cpu, _ in caps.values()) <= 4
        and sum(mem for _, mem in caps.values()) <= 4096,
        "stack_budget",
    )
    internal = lab.docker(
        "network", "inspect", stack.run_id + "_lab", "--format", "{{.Internal}}"
    )
    published = lab.docker("port", stack.containers["gateway"]["id"], "19443/tcp")
    require(internal == "true" and published == "127.0.0.1:19443", "isolation")
    m.update(
        internal_backend=True,
        front=published,
        bounded_logs=True,
        ownership_label=lab.LABEL,
    )


def problem(exc):
    local = {HERE, Q5, ROOT / "harness", ROOT / "iam-02", ROOT / "iam-02s"}
    r = dict(
        kind=type(exc).__name__,
        where=[
            Path(f.filename).name + ":" + str(f.lineno)
            for f in traceback.extract_tb(exc.__traceback__)
            if Path(f.filename).parent in local
        ][-6:],
    )
    if isinstance(exc, (Incomplete, RuntimeError)) and re.fullmatch(
        r"[A-Za-z0-9_]{1,64}", str(exc)
    ):
        r["reason"] = str(exc)
    return r


class Stop(Exception):
    """A mandatory contradiction has been observed on a controlled fixture."""


class Log:
    def __init__(self, path):
        self.path = path
        self.t0 = time.monotonic()
        self.cases = {}
        self.phase = "preflight"

    def event(self, phase, **entry):
        require(phase not in self.cases, "duplicate_id")
        self.phase = phase
        m = dict(
            utc=datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            offset_ms=round(1000 * (time.monotonic() - self.t0)),
            **entry,
        )
        self.cases[phase] = m
        print(phase, flush=True)
        self.save()
        require(m["offset_ms"] < 1_200_000, "runtime_limit")
        return m

    def save(self):
        lab.write(self.path / "cases.json", self.cases)


def run(id):
    arm = read(HERE / "arms" / (id + ".json"))
    track = arm["track"]
    assert id in ("A1-ON", "A9-MINT") and arm["arm"] == id
    mod = "keycloak_checks.py" if track == "A" else "composition.py"
    files = [
        "SCOPE.json",
        "images.json",
        "sources.json",
        "SCREENING.md",
        "arms/" + id + ".json",
        "qualify.py",
        mod,
    ]
    rev = frozen(arm, files)
    run_id = "iamv1qr-" + track.lower() + "-" + token_hex(5)
    dest = ROOT / "runs" / run_id
    dest.mkdir()
    print(run_id, flush=True)
    log = Log(dest)
    m = dict(
        stage=STAGE,
        run_id=run_id,
        arm=id,
        revision=arm["revision"],
        selection=arm["selection"],
        scope=arm["scope"],
        code_commit=rev,
        start=lab.now(),
        python=sys.version.split()[0],
        freeze={n: digest(HERE / n) for n in files},
        state="STARTED",
        cleanup="not started",
        limits=arm["isolation"],
    )
    stack = driver = None
    lab.write(dest / "manifest.json", m)
    try:
        m["host"] = preflight(arm)
        log.event("configure")
        isolate()
        if track == "A":
            from keycloak_checks import Decision

            stack = Stack(run_id)
        else:
            from composition import Composition

            stack = Composition(run_id)
        stack.configure()
        m["images"] = {**stack.images, "gateway": lab.IMAGES["proxy"]["image"]}
        require(
            m["images"]
            == {n: lab.IMAGES[k]["image"] for n, k in arm["images"].items()},
            "unexpected_service",
        )
        m["state"] = "FROZEN"
        lab.write(dest / "manifest.json", m)
        log.event("compose_start")
        stack.start()
        audit(stack, arm, m)
        log.event("readiness")
        if track == "A":
            stack.ready(lab.UP + "/realms/alpha" + DISCOVERY, 210)
            md = stack.ready(stack.issuer + DISCOVERY, 210)
            m["ready_s"] = round(time.monotonic() - log.t0, 2)
            log.event("browser")
            with Browser(stack, md) as s:
                m["browser"] = stack.observed["browser"]
                driver = Decision(s, log, Stop)
                try:
                    driver.evaluate()
                finally:
                    driver.cleanup()
        else:
            stack.evaluate(log, m, Stop)
        m["state"] = "EXECUTED"
    except Stop as exc:
        m.update(state="MANDATORY FAIL", phase=log.phase, stop=str(exc))
    except Exception as exc:
        m.update(state="BLOCKED", phase=log.phase, error=problem(exc))
        print(m["error"], flush=True)
    finally:
        if stack and "ui" in stack.observed:
            log.cases["ui"] = stack.observed["ui"]
        log.save()
        m["cases_sha256"] = digest(dest / "cases.json")
        if stack:
            try:
                m["owned"] = stack.owned or {
                    k: stack.list_owned(k) for k in ("container", "volume", "network")
                }
                stack.stop()
                m["remaining"] = {
                    k: len(stack.list_owned(k))
                    for k in ("container", "volume", "network")
                }
                require(
                    not stack.path.exists() and not any(m["remaining"].values()),
                    "cleanup_check",
                )
                m["cleanup"] = "owned ephemeral resources and temp files removed"
            except Exception as exc:
                m.update(cleanup="incomplete", cleanup_error=problem(exc))
        m.update(end=lab.now(), elapsed_s=round(time.monotonic() - log.t0, 3))
        lab.write(dest / "manifest.json", m)
        print(m["state"], m.get("phase", "end"), m["cleanup"], flush=True)
    return m["state"] in ("EXECUTED", "MANDATORY FAIL") and m["cleanup"].startswith(
        "owned"
    )


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--local-d0", required=True, choices=["A1-ON", "A9-MINT"])
    sys.exit(0 if run(parser.parse_args().local_d0) else 1)
