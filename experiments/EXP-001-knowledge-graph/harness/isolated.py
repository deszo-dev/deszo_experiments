"""Local Docker Desktop WSL2 or native Linux. Never use an external database."""

import ctypes
import json
import os
import platform
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENV = json.loads((ROOT / "kg-00/plan.json").read_bytes())["environment"]
PINS = json.loads((ROOT / "kg-00/versions.json").read_bytes())
WINDOWS = platform.system() == "Windows"
DOCKER = ["docker", "--context", "desktop-linux" if WINDOWS else "default"]
GIB = 1024**3
BINARY = ROOT / "target/kg-exp"
VENDOR = ROOT / "target/vendor"


def output(*argv):
    return subprocess.check_output(argv, cwd=ROOT, text=True, encoding="utf8").strip()


def docker(*args):
    return output(*DOCKER, *args)


def image(name):
    pin = PINS[name]
    return pin["image"] + "@" + pin["index"]


def host():
    endpoint = docker(
        "context", "inspect", DOCKER[-1], "--format", "{{.Endpoints.docker.Host}}"
    )
    if not endpoint.startswith("npipe://" if WINDOWS else "unix://"):
        raise RuntimeError("Local Engine required")
    info = json.loads(docker("info", "--format", "{{json .}}"))
    if str(info["CgroupVersion"]) != "2" or info["OSType"] != "linux":
        raise RuntimeError("Requires Linux with cgroup v2")
    images = {
        name: docker("image", "inspect", image(name), "--format", "{{.Id}}")
        for name in ("rust", "postgres")
    }
    return {
        "os": platform.platform(),
        "cpu": platform.processor(),
        "images": images,
        "docker": {
            k: info[k]
            for k in [
                "Driver",
                "NCPU",
                "MemTotal",
                "KernelVersion",
                "ServerVersion",
                "CgroupVersion",
            ]
        },
    }


def resources(guest_stats=None):
    if WINDOWS:
        vhd = Path(os.environ["LOCALAPPDATA"]) / "Docker/wsl/disk/docker_data.vhdx"
        disk = shutil.disk_usage(vhd.parent)
        stats = (
            guest_stats
            if guest_stats is not None
            else output(
                "wsl.exe",
                "--distribution",
                "docker-desktop",
                "--exec",
                "sh",
                "-c",
                "df -k /mnt/docker-desktop-disk; head -n 5 /proc/meminfo",
            ).splitlines()
        )
        guest = int(stats[1].split()[3]) * 1024
        guest_mem = (
            int(
                next(line for line in stats if line.startswith("MemAvailable")).split()[
                    1
                ]
            )
            * 1024
        )
        state = (ctypes.c_uint64 * 8)()
        state[0] = ctypes.sizeof(state)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(state)):
            raise OSError("GlobalMemoryStatusEx")
        free_mem = state[2]
        size = vhd.stat().st_size
    else:
        disk = shutil.disk_usage(docker("info", "--format", "{{.DockerRootDir}}"))
        guest = disk.free
        guest_mem = free_mem = (
            int(
                next(
                    line
                    for line in Path("/proc/meminfo").read_text().splitlines()
                    if line.startswith("MemAvailable")
                ).split()[1]
            )
            * 1024
        )
        size = 0
    return dict(
        host_bytes=disk.total,
        host_free=disk.free,
        guest_free=guest,
        host_ram_free=free_mem,
        guest_ram_free=guest_mem,
        vhdx_bytes=size,
    )


def check_space(start, now):
    s = ENV["storage"]
    reserve = max(
        s["host_reserve_gib"] * GIB,
        start["host_bytes"] * s["host_reserve_percent"] // 100,
    )
    growth = max(
        now["vhdx_bytes"] - start["vhdx_bytes"],
        start["guest_free"] - now["guest_free"],
        start["host_free"] - now["host_free"],
    )
    if (
        now["host_free"] < reserve + GIB
        or now["guest_free"] < (s["guest_reserve_gib"] + 1) * GIB
        or growth >= s["max_run_growth_gib"] * GIB
        or now["guest_ram_free"] < 512 * 1024**2
        or now["host_ram_free"] < 128 * 1024**2
    ):
        raise RuntimeError("D0 capacity limit reached")


def labels(run):
    return [
        "--label",
        "io.deszo.project=" + "-".join(run.split("-")[:2]),
        "--label",
        "io.deszo.run=" + run,
        "--label",
        "io.deszo.retention=ephemeral",
    ]


def container(run, role, net="none", *, quota=None):
    quota = quota or ENV["allocation"]["db" if role == "db" else "harness"]
    mem = f"{quota['memory_mib']}m"
    return DOCKER + [
        "run",
        "--rm",
        "--pull=never",
        "--platform",
        ENV["platform"],
        "--name",
        run + "-" + role,
        *labels(run),
        "--network",
        net,
        "--read-only",
        "--security-opt",
        "no-new-privileges",
        "--cap-drop",
        "ALL",
        "--cpus",
        str(quota["vcpu"]),
        "--memory",
        mem,
        "--memory-swap",
        mem,
        "--pids-limit",
        "128",
        "--log-driver",
        "local",
        "--log-opt",
        "max-size=2m",
        "--log-opt",
        "max-file=2",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777",
        "--entrypoint",
        "sh",
    ]


def check_limits(role):
    quota = ENV["stack_limits"] if role == "embedded" else ENV["allocation"][role]
    return (
        f'test "$(cat /sys/fs/cgroup/memory.max)" = "{quota["memory_mib"] * 1024**2}"; '
        f'test "$(cat /sys/fs/cgroup/cpu.max)" = "{quota["vcpu"] * 100000} 100000"; '
        'test "$(cat /sys/fs/cgroup/memory.swap.max)" = 0; '
    )


def rust(run, role, cmd, files, dest, net="none"):
    # The compiler uses a separate build-only tmpfs. Nothing is bind-mounted into the test stack.
    size = 480 if role == "build" else 48
    argv = container(run, role, net) + [
        "-i",
        "--user",
        "65534:65534",
        "--workdir",
        "/work",
        "--tmpfs",
        f"/work:rw,exec,nosuid,nodev,size={size}m,mode=1777",
        "-e",
        "CARGO_HOME=/work/.cargo",
        "-e",
        "KG_EPHEMERAL=D0",
        image("rust"),
        "-ec",
        check_limits("harness") + "tar xf -; " + cmd,
    ]
    with tempfile.TemporaryFile() as payload:
        with tarfile.open(fileobj=payload, mode="w") as tar:
            for src, name in files:
                tar.add(src, arcname=name)
        payload.seek(0)
        with dest.open("wb") as f:
            subprocess.run(argv, stdin=payload, stdout=f, check=True, cwd=ROOT)


def build(run, *, source=ROOT, dest=BINARY):
    if not VENDOR.is_dir():
        VENDOR.parent.mkdir(exist_ok=True)
        subprocess.run(
            [
                "cargo",
                "vendor",
                "--locked",
                "--offline",
                "--versioned-dirs",
                str(VENDOR),
            ],
            cwd=ROOT,
            check=True,
        )
    config = '[source.crates-io]\nreplace-with = "local"\n[source.local]\ndirectory = "/work/vendor"\n'
    cmd = (
        "mkdir -p .cargo; printf %s "
        + shlex.quote(config)
        + " >.cargo/config.toml; "
        + (
            "rustc --version >&2; cargo test --offline --locked -j 1 --quiet >&2; "
            "cargo build --offline --locked -j 1 --quiet >&2; cat target/debug/kg-exp"
        )
    )
    files = [
        (source / file, file)
        for file in (
            "Cargo.toml",
            "Cargo.lock",
            "harness/src",
            "adapters/postgres",
            "adapters/property",
        )
    ]
    rust(run, "build", cmd, files + [(VENDOR, "vendor")], dest)
    if dest == BINARY:
        (BINARY.parent / "build.key").write_text(build_key(), encoding="ascii")


def build_key():
    import hashlib

    digest = hashlib.sha256()
    paths = [
        ROOT / "Cargo.toml",
        ROOT / "Cargo.lock",
        *sorted((ROOT / "harness/src").glob("*.rs")),
        *sorted((ROOT / "adapters/postgres").glob("*.sql")),
        *sorted((ROOT / "adapters/property").glob("*.rs")),
        BINARY,
    ]
    digest.update(image("rust").encode())
    for path in paths:
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def ensure_binary(run):
    key = BINARY.parent / "build.key"
    if not (
        BINARY.exists()
        and key.exists()
        and key.read_text(encoding="ascii") == build_key()
    ):
        build(run)


def execute(run, dest, space, request=None, *, mode=None, binary=None):
    if mode is None:
        mode = "verify" if request is None else "assess"
    if mode not in {"verify", "assess", "adversarial", "history", "integrity"}:
        raise ValueError("Unknown verification mode")
    volume = run + "-data"
    if docker("volume", "ls", "--filter", "name=^" + volume + "$", "--quiet"):
        raise RuntimeError("Volume already exists")
    docker("volume", "create", *labels(run), volume)
    cid = None
    try:
        cfg = ENV["postgres"]
        opts = " ".join(
            "-c " + shlex.quote(k + "=" + str(v))
            for k, v in cfg.items()
            if k not in ("encoding", "locale")
        )
        start = check_limits("db") + (
            "export PGDATA=/var/lib/postgresql/data/d0; "
            "initdb -U postgres --locale=C --encoding=UTF8 --auth=trust >/dev/null; "
            "exec postgres -h 127.0.0.1 -k /tmp " + opts
        )
        cid = output(
            *container(run, "db"),
            "-d",
            "--user",
            "postgres",
            "--mount",
            "type=volume,src=" + volume + ",dst=/var/lib/postgresql/data",
            image("postgres"),
            "-ec",
            start,
        )
        for _ in range(40):
            if (
                subprocess.run(
                    DOCKER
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
            if not docker("ps", "-q", "--filter", "id=" + cid):
                raise RuntimeError("PostgreSQL stopped during init")
            time.sleep(0.4)
        else:
            raise RuntimeError("PostgreSQL not ready")
        space["initialized"] = resources()
        check_space(space["before"], space["initialized"])
        rust(
            run,
            "verify",
            f"chmod 500 kg-exp; exec ./kg-exp {mode} < input.json",
            [
                (binary or BINARY, "kg-exp"),
                (request or ROOT / "fixtures/generated/input.json", "input.json"),
            ],
            dest,
            "container:" + cid,
        )
        space["loaded"] = resources()
        check_space(space["before"], space["loaded"])
    finally:
        if cid and docker(
            "ps", "-q", "--filter", "id=" + cid, "--filter", "label=io.deszo.run=" + run
        ):
            docker("stop", "--timeout", "10", cid)
        if (
            docker(
                "volume",
                "inspect",
                volume,
                "--format",
                '{{index .Labels "io.deszo.run"}}',
            )
            == run
        ):
            # Auto-removal may still hold the mount briefly after docker stop.
            for _ in range(30):
                if not docker("ps", "-aq", "--filter", "volume=" + volume):
                    break
                time.sleep(0.2)
            docker("volume", "rm", volume)
