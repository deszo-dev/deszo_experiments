"""Build and run a pinned KG-07 worker. PostgreSQL stays offline on an owned volume."""

import shlex
import sys
import subprocess
import uuid

from common import ROOT, KG, digest, sha, require, git

sys.path.insert(0, str(ROOT))
from harness import (
    isolated as env,
    kg05_stack,
    kg05b_stack,
    property_stack,
)  # noqa: E402

WORKER = KG / "harness/worker.rs"
BIN = ROOT / "target/kg07-pg"


def sources():
    files = [(ROOT / p, p) for p in ("Cargo.toml", "Cargo.lock")]
    for folder, pattern in [("harness/src", "*.rs"), ("adapters/postgres", "*.sql")]:
        for f in sorted((ROOT / folder).glob(pattern)):
            if f.name != "main.rs":
                files.append((f, f.relative_to(ROOT).as_posix()))
    return files + [(WORKER, "harness/src/main.rs")]


def check_local():
    work = ROOT / "target/kg07-check"
    for src, rel in sources():
        dst = work / rel
        dst.parent.mkdir(exist_ok=True, parents=True)
        dst.write_bytes(src.read_bytes())
    subprocess.run(
        [
            "cargo",
            "check",
            "--quiet",
            "--locked",
            "--offline",
            "--target-dir",
            ROOT / "target/kg07-check-target",
        ],
        cwd=work,
        check=True,
    )


def build():
    inputs = sources()
    key = digest(
        [env.image("rust")] + [(name, sha(path.read_bytes())) for path, name in inputs]
    )
    stamp = BIN.with_suffix(".key")
    if (
        BIN.exists()
        and stamp.exists()
        and stamp.read_text() == digest([key, sha(BIN.read_bytes())])
    ):
        return
    if not env.VENDOR.is_dir():
        subprocess.run(
            [
                "cargo",
                "vendor",
                "--locked",
                "--offline",
                "--versioned-dirs",
                str(env.VENDOR),
            ],
            check=True,
            cwd=ROOT,
        )
    config = '[source.crates-io]\nreplace-with = "local"\n[source.local]\ndirectory = "/work/vendor"\n'
    cmd = (
        "mkdir -p .cargo; printf %s " + shlex.quote(config) + " >.cargo/config.toml; "
        "cargo build --locked --offline -j 1 --quiet >&2; cat target/debug/kg-exp"
    )
    tmp = BIN.with_suffix(".building")
    env.rust(
        "exp001-kg07-" + uuid.uuid4().hex[:10],
        "build",
        cmd,
        inputs + [(env.VENDOR, "vendor")],
        tmp,
    )
    tmp.replace(BIN)
    stamp.write_text(digest([key, sha(BIN.read_bytes())]), encoding="ascii")


def execute(source, dest):
    before = kg05b_stack.resources()
    env.check_space(before, before)
    build()
    run = "exp001-kg07-" + uuid.uuid4().hex[:12]
    require(BIN.stat().st_size < 108 * 2**20, "stage capacity")
    snapshots = [before]
    with kg05_stack.store(run, "B1") as vol:
        with property_stack.postgres(run, vol, "load") as cid:
            cmd = (
                env.check_limits("harness")
                + "cd /stage; "
                + f"head -c {BIN.stat().st_size} > worker; chmod 500 worker; exec ./worker"
            )
            args = env.container(run, "decision", "container:" + cid) + [
                "--user",
                "65534:65534",
                "--tmpfs",
                "/stage:rw,exec,nosuid,nodev,size=112m,mode=1777",
                "-i",
                "-e",
                "KG_EPHEMERAL=D0",
                env.image("rust"),
                "-ec",
                cmd,
            ]
            with dest.open("xb") as out, subprocess.Popen(
                args, stdin=subprocess.PIPE, stdout=out
            ) as proc:
                import threading
                import time
                import shutil

                errors = []

                def feed():
                    try:
                        with proc.stdin:
                            for path in (BIN, source):
                                with path.open("rb") as f:
                                    shutil.copyfileobj(f, proc.stdin, 2**18)
                    except Exception as error:
                        errors.append(error)

                t = threading.Thread(target=feed, daemon=True)
                t.start()
                deadline = time.monotonic() + 3600  # offline only, no network permission
                try:
                    while True:
                        try:
                            code = proc.wait(timeout=45)
                            break
                        except subprocess.TimeoutExpired:
                            require(time.monotonic() < deadline, "worker timeout")
                            v = kg05b_stack.resources(cid)
                            env.check_space(before, v)
                            snapshots.append(v)
                except BaseException:
                    for container in env.docker(
                        "ps",
                        "-q",
                        "--filter",
                        "name=^/" + run + "-decision$",
                        "--filter",
                        "label=io.deszo.run=" + run,
                    ).splitlines():
                        env.docker("stop", "--timeout", "5", container)
                    proc.kill()
                    raise
                t.join()
                require(code == 0 and not errors, "decision worker or input failed")
            stats = env.docker(
                "exec",
                cid,
                "sh",
                "-ec",
                "cat /sys/fs/cgroup/memory.peak; grep '^usage_usec ' /sys/fs/cgroup/cpu.stat",
            ).split()
        closed = kg05_stack.closed(run, "B1", vol)
    after = kg05b_stack.resources()
    env.check_space(before, after)
    return dict(
        id=run,
        commit=git("rev-parse", "HEAD"),
        binary=sha(BIN.read_bytes()),
        space=snapshots + [after],
        footprint=closed,
        environment=env.ENV,
        images={k: env.image(k) for k in ("rust", "postgres")},
        pg_cpu_us=int(stats[2]),
        pg_peak_bytes=int(stats[0]),
        cleanup=True,
    )


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        check_local()
    elif sys.argv[1:] == ["--build"]:
        before = kg05b_stack.resources()
        env.check_space(before, before)
        build()
        env.check_space(before, kg05b_stack.resources())
    else:
        raise SystemExit("use --check or --build")
