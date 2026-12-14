"""Isolated native Oxigraph build. Only prepare() downloads build dependencies."""

import hashlib
import shlex
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import time
import uuid
import zipfile
from contextlib import contextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from harness import isolated as env
from harness.isolated import ROOT, docker, output

BUILD = "rust@sha256:408fe88047cef61a2087653b0c5255fa51c0f2d6d94ddedd7a2562a9b91a46f6"
CLANG = (
    "https://files.pythonhosted.org/packages/1d/fc/716c1e62e512ef1c160e7984a73a5fc7df45166f2ff3f254e71c58076f7c/"
    "libclang-18.1.1-py2.py3-none-manylinux2010_x86_64.whl"
)
SHA = "c533091d8a3bbf7460a00cb6c1a71da93bffe148f172c7d03b1c31fbf8aa2a0b"
WHEEL = ROOT / "target/libclang.whl"
BINARY = ROOT / "target/kg-oxigraph"
VENDOR = ROOT / "target/ox-vendor"
MANIFEST = "adapters/oxigraph/Cargo.toml"
FILES = [
    "Cargo.toml",
    MANIFEST,
    "adapters/oxigraph/Cargo.lock",
    "adapters/oxigraph/src",
    "harness/src",
]


def prepare():
    WHEEL.parent.mkdir(exist_ok=True)
    if not WHEEL.exists():
        with urllib.request.urlopen(CLANG, timeout=90) as response:
            WHEEL.write_bytes(response.read())
    verify_wheel()
    subprocess.run(
        ["cargo", "fetch", "--manifest-path", MANIFEST, "--locked"],
        cwd=ROOT,
        check=True,
    )
    subprocess.run(
        [
            "cargo",
            "vendor",
            "--manifest-path",
            MANIFEST,
            "--locked",
            "--offline",
            "--versioned-dirs",
            str(VENDOR),
        ],
        cwd=ROOT,
        check=True,
    )


def verify_wheel():
    if hashlib.sha256(WHEEL.read_bytes()).hexdigest() != SHA:
        raise ValueError("libclang wheel checksum")


def base(run, role, volume):
    return env.container(run, role, quota=env.ENV["stack_limits"]) + [
        "--mount",
        "type=volume,src=" + volume + ",dst=/work,volume-nocopy",
        "--workdir",
        "/work",
    ]


@contextmanager
def scratch(run, role):
    volume = run + "-" + role
    if docker("volume", "ls", "--filter", "name=^" + volume + "$", "-q"):
        raise RuntimeError("volume already present")
    docker("volume", "create", *env.labels(run), volume)
    try:
        output(
            *base(run, "init", volume),
            "--user",
            "0:0",
            env.image("rust"),
            "-ec",
            "chmod 1777 /work; touch .initialized",
        )
        yield volume
    finally:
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
            for _ in range(30):
                if not docker("ps", "-aq", "--filter", "volume=" + volume):
                    break
                time.sleep(0.2)
            docker("volume", "rm", volume)


def send(argv, files, dest):
    with tempfile.TemporaryFile() as payload:
        with tarfile.open(fileobj=payload, mode="w") as tar:
            for src, name in files:
                tar.add(src, arcname=name)
        payload.seek(0)
        with dest.open("wb") as out:
            subprocess.run(argv, stdin=payload, stdout=out, cwd=ROOT, check=True)


def build(run, volume, initial=True, *, source=ROOT, dest=BINARY):
    files = [(source / x, x) for x in FILES]
    if initial:
        verify_wheel()
        with zipfile.ZipFile(WHEEL) as archive:
            lib = next(
                x for x in archive.namelist() if x.endswith("/native/libclang.so")
            )
            path = ROOT / "target/libclang.so"
            path.write_bytes(archive.read(lib))
        files.extend([(path, "libclang.so"), (VENDOR, "vendor")])
    cfg = '[source.crates-io]\nreplace-with = "local"\n[source.local]\ndirectory = "/work/vendor"\n'
    cmd = (
        env.check_limits("embedded")
        # Reusing the build volume can otherwise reuse a newer binary from a different checkout.
        + "tar xf -; touch harness/src/*.rs adapters/oxigraph/src/*.rs; "
        + "mkdir -p .cargo /work/tmp; export TMPDIR=/work/tmp; printf %s "
        + shlex.quote(cfg)
        + (
            " > .cargo/config.toml; cd adapters/oxigraph; rustc --version >&2; "
            "cargo build --offline --locked -j 3 >&2; cargo test --offline --locked -j 3 >&2; cat target/debug/kg-oxigraph"
        )
    )
    argv = base(run, "build", volume) + [
        "-i",
        "--user",
        "65534:65534",
        "-e",
        "CARGO_HOME=/work/.cargo",
        "-e",
        "LIBCLANG_PATH=/work",
        "-e",
        "BINDGEN_EXTRA_CLANG_ARGS=-isystem /usr/lib/gcc/x86_64-linux-gnu/12/include",
        BUILD,
        "-ec",
        cmd,
    ]
    send(argv, files, dest)
    if dest == BINARY:
        BINARY.with_suffix(".key").write_text(build_key(), encoding="ascii")


def build_key():
    digest = hashlib.sha256((BUILD + SHA).encode())
    for path in [BINARY, Path(__file__), *(ROOT / x for x in FILES)]:
        for file in sorted(path.glob("*.rs")) if path.is_dir() else [path]:
            digest.update(hashlib.sha256(file.read_bytes()).digest())
    return digest.hexdigest()


def ensure_binary(run):
    key = BINARY.with_suffix(".key")
    if (
        BINARY.exists()
        and key.exists()
        and key.read_text(encoding="ascii") == build_key()
    ):
        return
    with scratch(run, "build") as volume:
        build(run, volume)


def run_id():
    return "exp001-kg02-" + uuid.uuid4().hex[:12]


if __name__ == "__main__":
    if sys.argv[1:] == ["--prepare"]:
        prepare()
    elif len(sys.argv) == 1:
        run = run_id()
        env.host()
        before = env.resources()
        env.check_space(before, before)
        with scratch(run, "build") as volume:
            build(run, volume)
        env.check_space(before, env.resources())
    else:
        sys.exit("usage: python harness/oxbuild.py [--prepare]")
