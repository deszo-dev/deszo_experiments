"""Run only the frozen local D0 stack. Persist measurements, never HTTP payloads."""

import argparse
import datetime as dt
import hashlib
from importlib.metadata import version
import json
import logging
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import time
import traceback
from email.utils import parsedate_to_datetime

from provider_v1 import Browser, Stack, CFG, ROOT, HERE, DISCOVERY, isolate, lab
from controls_v1 import Controls
from checks import Incomplete


def digest(path):
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def check(ok, code):
    if not ok:
        raise Incomplete(code)


def verify():
    refs = json.loads((HERE / "sources.json").read_bytes())["inputs"]
    for name, rec in refs.items():
        check(digest(ROOT / name) == rec["sha256"], "input_changed")
    for line in (ROOT / CFG["mcp"]["lock"]).read_text(encoding="utf8").splitlines():
        if "==" in line:
            key, v = line.split("==")
            check(version(key) == v, "dependency_drift")
    check(
        CFG["realm"]["clientSessionIdleTimeout"] == 604800
        and CFG["realm"]["ssoSessionIdleTimeout"] == 604800
        and all(c["mode"] == "online" for c in CFG["clients"].values())
        and CFG["realm"]["accessTokenLifespan"] == 300,
        "policy",
    )
    check(CFG["arms"]["K-RESOURCE-V1"]["flags"] == ["resource-indicators"], "features")


def preflight():
    host = lab.preflight()
    check(
        not lab.docker("ps", "-aq", "--filter", "label=io.deszo.project=EXP-002"),
        "other_iam_stack",
    )
    disk = subprocess.check_output(
        [
            "wsl.exe",
            "--distribution",
            "docker-desktop",
            "--exec",
            "df",
            "-k",
            "/mnt/docker-desktop-disk",
        ]
    )
    host["guest_disk_free_kib"] = int(disk.splitlines()[-1].split()[3])
    check(host["guest_disk_free_kib"] >= 24 * 1024 * 1024, "guest_space")
    for port in CFG["limits"]["ports"]:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", port))
    locks = json.loads((HERE / "images.json").read_bytes())["images"]
    for item in locks.values():
        ref = item["image"]
        full = lab.docker(
            "image", "inspect", "--format", "{{.Id}} {{.Os}}/{{.Architecture}}", ref
        )
        check(full == item["platform_digest"] + " linux/amd64", "digest_mismatch")
    return host


def fault(exc):
    where = traceback.extract_tb(exc.__traceback__)
    detail = {
        "kind": type(exc).__name__,
        "location": [
            f"{Path(frame.filename).name}:{frame.lineno}"
            for frame in where
            if Path(frame.filename).parent in (HERE, ROOT / "harness")
        ][-5:],
    }
    if isinstance(exc, Incomplete) and re.fullmatch(r"[A-Za-z0-9_/]{1,64}", str(exc)):
        detail["reason"] = str(exc)
    return detail


def run():
    logging.disable(logging.CRITICAL)
    run_id = "iamv1q-resource-" + secrets.token_hex(5)
    dest = ROOT / "runs" / run_id
    dest.mkdir()
    print("Run", run_id, flush=True)
    files = [
        "sources.json",
        "images.json",
        "profile.json",
        "historical-map.csv",
        "SCREENING.md",
        "ONLINE.md",
        "run.py",
        "provider_v1.py",
        "controls_v1.py",
        "read_gateway.py",
        "sdk_login.py",
        "accounts.py",
    ]
    m = dict(
        run_id=run_id,
        stage=CFG["stage"],
        arm="K-RESOURCE-V1",
        mode=CFG["mode"],
        start=lab.now(),
        base=CFG["input_commit"],
        profile=CFG["revision"],
        python=sys.version.split()[0],
        freeze={n: digest(HERE / n) for n in files},
        selection=CFG["selection"],
        budget=CFG["limits"],
        state="STARTED",
        cleanup="not started",
    )
    start = time.monotonic()
    stack = None
    driver = None
    cases = {}
    step = "verify"
    lab.write(dest / "manifest.json", m)
    try:
        verify()
        step = "preflight"
        m["host"] = preflight()
        step = "configure"
        isolate()
        stack = Stack(run_id)
        stack.configure()
        m["images"] = {**stack.images, "gateway": lab.IMAGES["proxy"]["image"]}
        m["state"] = "FROZEN"
        lab.write(dest / "manifest.json", m)
        step = "start"
        stack.start()
        caps = {
            s: [c["cpu"], int(c["ram"] / 1048576)] for s, c in stack.containers.items()
        }
        m["actual_caps"] = caps
        check(
            caps == CFG["limits"]["container_caps"]
            and sum(k[0] for k in caps.values()) <= 4
            and sum(k[1] for k in caps.values()) <= 4096,
            "whole_stack_caps",
        )
        step = "readiness"
        stack.ready(lab.UP + "/realms/alpha" + DISCOVERY, 210)
        md = stack.ready(stack.issuer + DISCOVERY, 210)
        m["ready_s"] = round(time.monotonic() - start, 2)
        current = parsedate_to_datetime(
            stack.call("GET", stack.issuer + DISCOVERY).headers["Date"]
        )
        m["http_date_delta_s"] = round(
            (dt.datetime.now(dt.timezone.utc) - current).total_seconds(), 2
        )
        step = "client"
        with Browser(stack, md) as s:
            m["browser"] = stack.observed["browser"]
            driver = Controls(s, cases)
            try:
                driver.evaluate()
            finally:
                driver.cleanup()
        m["state"] = "EXECUTED"
    except Exception as exc:
        m.update(
            state="BLOCKED", phase=driver.phase if driver else step, error=fault(exc)
        )
        print(m["phase"], m["error"], flush=True)
    finally:
        if stack and "ui" in stack.observed:
            cases["ui"] = stack.observed["ui"]
        lab.write(dest / "cases.json", cases)
        m["cases_sha256"] = digest(dest / "cases.json")
        try:
            if stack:
                stack.stop()
                m["cleanup"] = (
                    "own project, labeled volumes and temporary files removed"
                )
        except Exception as exc:
            m.update(cleanup="incomplete", cleanup_error=fault(exc), state="BLOCKED")
        m.update(end=lab.now(), elapsed_s=round(time.monotonic() - start, 2))
        lab.write(dest / "manifest.json", m)
        print(m["state"], m["cleanup"], flush=True)
    return m["state"] == "EXECUTED"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--local-d0", action="store_true", required=True)
    parser.parse_args()
    sys.exit(0 if run() else 1)
