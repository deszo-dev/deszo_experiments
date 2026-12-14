"""KG-05 reuses the KG-00 quotas, offline network, image pins and volume ownership checks."""

import subprocess
import tarfile
import tempfile
from contextlib import contextmanager

from harness import (
    isolated as env,
    kg05_build as binaries,
    property_stack as stack,
    oxbuild as ox,
)

MODES = {
    "B1": ["B1"],
    "B1-C": ["B1-C"],
    "B2": ["B2-T", "B2-B"],
    "B3": ["B3-T", "B3-B"],
    "B4": ["B4"],
}
JVM = [("-Xmx1536m" if s.startswith("-Xmx") else s) for s in stack.JVM]
TX_MS = 10000


@contextmanager
def store(run, engine):
    if engine == "B2":
        with stack.age(run) as mounts:
            yield mounts
    elif engine in ("B1", "B1-C"):
        with stack.volume(run, "data") as name:
            yield ["--mount", f"type=volume,src={name},dst=/var/lib/postgresql/data"]
    else:
        with ox.scratch(run, "data") as name:
            yield name


def closed(run, engine, volume):
    if engine != "B4":
        return stack.footprint(run, "B3" if engine == "B3" else "B2", volume)
    args = env.container(run, "size") + [
        "--user",
        "65534:65534",
        "--mount",
        f"type=volume,src={volume},dst=/work,readonly,volume-nocopy",
        env.image("rust"),
        "-ec",
        "cd /work/db; du -sB1 .; du -sb .; du -cB1 *.log | tail -1",
    ]
    allocated, apparent, log = [
        int(line.split()[0]) for line in env.output(*args).splitlines()
    ]
    return dict(
        root="/work/db",
        allocated_bytes=allocated,
        apparent_bytes=apparent,
        included_log="*.log",
        log_allocated_bytes=log,
    )


def issue(run, role, volume, arm, phase, request, dest, cid=None):
    embedded = cid is None
    neo = arm.startswith("B3")
    rdf = arm == "B4"
    mode = "bench " + ("" if rdf else arm + " ") + phase
    cmd = env.check_limits("embedded" if embedded else "harness")
    cmd += "tar -C /stage -xf -; chmod 500 /stage/worker; "
    files = [(binaries.OX if rdf else binaries.PG, "worker"), (request, "input")]
    if embedded:
        args = ox.base(run, role, volume)
        args.extend(["-e", "KG_STORE=/work/" + ("neo" if neo else "db")])
    else:
        args = env.container(run, role, "container:" + cid)
    if neo:
        cmd += "cd /stage; "
        files.append((stack.JAVA, "Embedded.java"))
        args.extend(
            [
                "--hostname",
                "localhost",
                "-e",
                "KG_JVM=" + " ".join(JVM),
                "-e",
                f"KG_PAGE_CACHE={stack.PAGE_CACHE_MIB}",
                "-e",
                f"KG_TX_MS={90000 if phase == 'load' else TX_MS}",
            ]
        )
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
            cmd + "exec /stage/worker " + mode + " < /stage/input",
        ]
    )
    # This outer limit also covers startup, ingestion, audit and shutdown.
    with tempfile.TemporaryFile() as payload:
        with tarfile.open(fileobj=payload, mode="w") as tar:
            for f, name in files:
                tar.add(f, arcname=name)
        if payload.tell() > 108 * 2**20:
            raise ValueError("input exceeds isolated stage capacity")
        payload.seek(0)
        with dest.open("wb") as stream:
            try:
                subprocess.run(
                    args, stdin=payload, stdout=stream, timeout=1800, check=True
                )
            except (subprocess.TimeoutExpired, KeyboardInterrupt):
                for container in env.docker(
                    "ps",
                    "-q",
                    "--filter",
                    "name=^/" + run + "-" + role + "$",
                    "--filter",
                    "label=io.deszo.run=" + run,
                ).splitlines():
                    env.docker("stop", "--timeout", "5", container)
                raise


def execute(run, volume, arm, phase, request, dest):
    role = phase + "-" + arm.lower()
    if arm.startswith(("B3", "B4")):
        issue(run, role, volume, arm, phase, request, dest)
        return None
    with stack.postgres(run, volume, "load" if phase == "load" else role) as cid:
        empty = int(
            env.docker(
                "exec", cid, "du", "-sB1", "/var/lib/postgresql/data/d0"
            ).split()[0]
        )
        issue(run, role, volume, arm, phase, request, dest, cid)
        usage = env.docker(
            "exec",
            cid,
            "sh",
            "-ec",
            "cat /sys/fs/cgroup/memory.peak; grep '^usage_usec ' /sys/fs/cgroup/cpu.stat; du -sB1 /var/lib/postgresql/data/d0",
        ).splitlines()
        return dict(
            initial_bytes=empty,
            peak_bytes=int(usage[0]),
            cpu_us=int(usage[1].split()[1]),
            open_bytes=int(usage[2].split()[0]),
        )
