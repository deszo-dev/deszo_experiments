"""Isolated, persistent D0 stacks. Each suite owns all of its volumes."""

import shlex
import subprocess
import time
from contextlib import contextmanager

from harness import agebuild, isolated as env, oxbuild

JAVA = env.ROOT / "adapters/property/Embedded.java"
JVM = [
    "-Djna.tmpdir=/stage",
    "-XX:ActiveProcessorCount=4",
    "-Xms256m",
    "-Xmx1024m",
    "-XX:MaxDirectMemorySize=384m",
    "-XX:+UseSerialGC",
]
PAGE_CACHE_MIB = 512


@contextmanager
def volume(run, name):
    # Docker seeds the two extension directories and PGDATA from the pinned PG image.
    v = run + "-" + name
    if env.docker("volume", "ls", "--filter", "name=^" + v + "$", "-q"):
        raise RuntimeError("volume already present")
    env.docker("volume", "create", *env.labels(run), v)
    try:
        yield v
    finally:
        owner = env.docker(
            "volume", "inspect", v, "--format", '{{index .Labels "io.deszo.run"}}'
        )
        for _ in range(30):
            if not env.docker("ps", "-aq", "--filter", "volume=" + v):
                break
            time.sleep(0.2)
        if owner != run or env.docker("ps", "-aq", "--filter", "volume=" + v):
            raise RuntimeError(f"Cannot remove {v}")
        env.docker("volume", "rm", v)


@contextmanager
def age(run):
    with volume(run, "lib") as lib, volume(run, "sql") as sql, volume(
        run, "data"
    ) as data:
        libdir = "/usr/lib/postgresql/17/lib"
        extdir = "/usr/share/postgresql/17/extension"
        mounts = [
            f"type=volume,src={lib},dst={libdir}",
            f"type=volume,src={sql},dst={extdir}",
        ]
        cmd = env.container(run, "extension") + [
            "-i",
            "--user",
            "0:0",
            "--mount",
            mounts[0],
            "--mount",
            mounts[1],
            env.image("postgres"),
            "-ec",
            f"cd /tmp; tar xf -; cp age.so {libdir}/; cp age.control age--*.sql {extdir}/",
        ]
        with agebuild.ARCHIVE.open("rb") as f:
            subprocess.run(cmd, stdin=f, check=True)
        yield [
            "--mount",
            mounts[0] + ",readonly",
            "--mount",
            mounts[1] + ",readonly",
            "--mount",
            f"type=volume,src={data},dst=/var/lib/postgresql/data",
        ]


@contextmanager
def postgres(run, mounts, phase):
    opts = " ".join(
        "-c " + shlex.quote(k + "=" + str(v))
        for k, v in env.ENV["postgres"].items()
        if k not in ("encoding", "locale")
    )
    cmd = env.check_limits("db") + "export PGDATA=/var/lib/postgresql/data/d0; "
    if phase in ("load", "integrity", "lag"):
        cmd += "initdb -U postgres --locale=C --encoding=UTF8 --auth=trust >/dev/null; "
    cmd += "exec postgres -h 127.0.0.1 -k /tmp " + opts
    cid = env.output(
        # A stopped --rm container may still own its name during cleanup.
        *env.container(run, "db-" + phase, quota=env.ENV["allocation"]["db"]),
        "-d",
        "--user",
        "postgres",
        *mounts,
        env.image("postgres"),
        "-ec",
        cmd,
    )
    try:
        for _ in range(60):
            if (
                subprocess.run(
                    env.DOCKER
                    + [
                        "exec",
                        cid,
                        "pg_isready",
                        "-q",
                        "-h",
                        "127.0.0.1",
                        "-U",
                        "postgres",
                    ],
                    capture_output=True,
                ).returncode
                == 0
            ):
                break
            if not env.docker("ps", "-q", "--filter", "id=" + cid):
                raise RuntimeError("PostgreSQL stopped during init")
            time.sleep(0.4)
        else:
            raise RuntimeError("PostgreSQL not ready")
        yield cid
    finally:
        if env.docker(
            "ps", "-q", "--filter", "id=" + cid, "--filter", "label=io.deszo.run=" + run
        ):
            env.docker("stop", "--timeout", "30", cid)


def footprint(run, arm, store):
    # Measure the closed store on its own volume. Exclude extension installs,
    # container images, client binaries and the input transfer.
    if arm == "B2":
        image, user, source, root, log = (
            "postgres",
            "postgres",
            run + "-data",
            "/work/d0",
            "pg_wal",
        )
    else:
        image, user, source, root, log = (
            "neo4j",
            "neo4j",
            store,
            "/work/neo",
            "data/transactions",
        )
    args = env.container(run, "size") + [
        "--user",
        user,
        "--mount",
        f"type=volume,src={source},dst=/work,readonly,volume-nocopy",
        env.image(image),
        "-ec",
        f"cd {root}; du -sB1 .; du -sb .; du -sB1 {log}",
    ]
    total, apparent, transactions = [
        int(line.split()[0]) for line in env.output(*args).splitlines()
    ]
    return dict(
        root=root,
        allocated_bytes=total,
        apparent_bytes=apparent,
        included_log=log,
        log_allocated_bytes=transactions,
    )


def execute(run, arm, request, phase, dest, store):
    if phase not in (
        "load",
        "resume",
        "erased",
        "integrity",
        "batch",
        "targeted",
        "lag",
        "recover",
    ):
        raise ValueError(phase)
    files = [(env.BINARY, "kg-exp"), (request, "input.json")]
    cmd = f"chmod 500 kg-exp; exec ./kg-exp property {arm} {phase} < input.json"
    if arm == "B2":
        with postgres(run, store, phase) as cid:
            env.rust(run, "verify-" + phase, cmd, files, dest, "container:" + cid)
    elif arm == "B3":
        argv = oxbuild.base(run, phase, store) + [
            "--hostname",
            "localhost",
            "--user",
            "neo4j",
            "--tmpfs",
            "/stage:rw,exec,nosuid,nodev,size=104m,mode=1777",
            "-i",
            "-e",
            "KG_EPHEMERAL=D0",
            "-e",
            "KG_JVM=" + " ".join(JVM),
            "-e",
            f"KG_PAGE_CACHE={PAGE_CACHE_MIB}",
            env.image("neo4j"),
            "-ec",
            env.check_limits("embedded") + "cd /stage; tar xf -; " + cmd,
        ]
        oxbuild.send(argv, files + [(JAVA, "Embedded.java")], dest)
    else:
        raise ValueError(arm)
