"""Deliver only executables to tmpfs, stream D2 chunks directly to the isolated worker."""

import shutil
import subprocess
import threading
import time
import uuid
from contextlib import nullcontext
from harness import (
    isolated as env,
    kg05_build as binaries,
    kg05_stack,
    oxbuild,
    property_stack,
)


def guest_stats(container=None, neo=False):
    # Both paths live on Docker Desktop's Linux data disk. No bind mounts.
    if container:
        mount = "/work" if neo else "/var/lib/postgresql/data"
        output = env.docker(
            "exec", container, "sh", "-ec", f"df -k {mount}; head -n 5 /proc/meminfo"
        )
    else:
        run = "exp001-kg05b-" + uuid.uuid4().hex[:12]
        args = env.container(run, "space") + [
            "--user",
            "65534:65534",
            env.image("rust"),
            "-ec",
            "df -k /; head -n 5 /proc/meminfo",
        ]
        output = env.output(*args)
    return output.splitlines()


def resources(container=None, neo=False):
    if not env.WINDOWS:
        return env.resources()
    # Retry a failed command, never a measured capacity violation.
    for attempt in range(3):
        try:
            return env.resources(guest_stats(container, neo))
        except subprocess.CalledProcessError:
            if attempt == 2:
                raise
            print("Docker capacity probe failed, retry", attempt + 1, flush=True)
            time.sleep(attempt + 1)


def invoke(run, volume, arm, phase, source, dest, task, start, snapshots):
    neo = arm.startswith("B3")
    role = phase + "-" + task
    database = (
        nullcontext(None)
        if neo
        else property_stack.postgres(run, volume, "load" if phase == "load" else role)
    )
    with database as cid:
        if neo:
            args = oxbuild.base(run, role, volume)
            args.extend(
                [
                    "--hostname",
                    "localhost",
                    "-e",
                    "KG_JVM=" + " ".join(kg05_stack.JVM),
                    "-e",
                    f"KG_PAGE_CACHE={property_stack.PAGE_CACHE_MIB}",
                    "-e",
                    f"KG_TX_MS={90000 if phase=='load' else kg05_stack.TX_MS}",
                ]
            )
        else:
            args = env.container(run, role, "container:" + cid)
        files = [(binaries.PG, "worker")]
        if neo:
            files.append((property_stack.JAVA, "Embedded.java"))
        cmd = env.check_limits("embedded" if neo else "harness") + "cd /stage; "
        for path, name in files:
            cmd += f"head -c {path.stat().st_size} > {name}; "
        if sum(p.stat().st_size for p, _ in files) > 108 * 2**20:
            raise ValueError("worker does not fit stage")
        mode = "replay" if arm == "D3" else f"grouped {arm} {phase}"
        cmd += f"chmod 500 worker; exec ./worker {mode}"
        args.extend(
            [
                "--user",
                "neo4j" if neo else "65534:65534",
                "--tmpfs",
                "/stage:rw,exec,nosuid,nodev,size=112m,mode=1777",
                "-i",
                "-e",
                "KG_EPHEMERAL=D0",
                env.image("neo4j" if neo else "rust"),
                "-ec",
                cmd,
            ]
        )
        failures = []
        with dest.open("wb") as output, subprocess.Popen(
            args, stdin=subprocess.PIPE, stdout=output
        ) as proc:

            def feed():
                try:
                    with proc.stdin:
                        for path in [p for p, _ in files] + [source]:
                            with path.open("rb") as f:
                                shutil.copyfileobj(f, proc.stdin, length=256 * 1024)
                except OSError as exc:
                    failures.append(exc)

            t = threading.Thread(target=feed, daemon=True)
            t.start()
            try:
                end = time.monotonic() + 1800
                while True:
                    try:
                        rc = proc.wait(timeout=min(45, max(0, end - time.monotonic())))
                        break
                    except subprocess.TimeoutExpired:
                        if time.monotonic() >= end:
                            raise
                        snap = resources(cid or run + "-" + role, neo)
                        snapshots[f"{run}-{role}-{len(snapshots)}"] = snap
                        env.check_space(start, snap)
            except BaseException:
                for container in env.docker(
                    "ps",
                    "-q",
                    "--filter",
                    "name=^/" + run + "-" + role + "$",
                    "--filter",
                    "label=io.deszo.run=" + run,
                ).splitlines():
                    env.docker("stop", "--timeout", "5", container)
                proc.kill()
                proc.wait()
                raise
            t.join()
            if rc:
                raise RuntimeError(f"{task} {phase} worker exited {rc}")
            if failures:
                raise failures[0]
        if not neo:
            stats = env.docker(
                "exec",
                cid,
                "sh",
                "-ec",
                "cat /sys/fs/cgroup/memory.peak; grep '^usage_usec ' /sys/fs/cgroup/cpu.stat",
            ).split()
            return dict(peak_bytes=int(stats[0]), cpu_us=int(stats[2]))
