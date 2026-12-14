"""Offline, optimized Linux binaries separate from the correctness builds."""

import hashlib
import shlex
import zipfile
from harness import isolated as env, oxbuild as ox

ROOT = env.ROOT
PG = ROOT / "target/kg05-exp"
OX = ROOT / "target/kg05-ox"
PG_FILES = [
    "Cargo.toml",
    "Cargo.lock",
    "adapters/postgres",
    "adapters/property",
    "harness/src",
]


def sources(oxigraph):
    return sorted(
        f
        for rel in (ox.FILES if oxigraph else PG_FILES)
        for f in ([ROOT / rel] if (ROOT / rel).is_file() else (ROOT / rel).glob("*"))
        if f.is_file() and f.suffix in (".rs", ".java", ".sql", ".toml", ".lock")
    )


def key(oxigraph, binary):
    h = hashlib.sha256((ox.BUILD if oxigraph else env.image("rust")).encode())
    for p in [binary, ROOT / "harness/kg05_build.py", *sources(oxigraph)]:
        h.update(hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


def build(run, volume, oxigraph, initial=True):
    binary = OX if oxigraph else PG
    files = [(f, f.relative_to(ROOT).as_posix()) for f in sources(oxigraph)]
    args = ox.base(run, "compile", volume) + [
        "-i",
        "--user",
        "65534:65534",
        "-e",
        "CARGO_HOME=/work/.cargo",
        "-e",
        "CARGO_PROFILE_RELEASE_OPT_LEVEL=2",
    ]
    cfg = '[source.crates-io]\nreplace-with = "local"\n[source.local]\ndirectory = "/work/vendor"\n'
    if initial:
        files.append((ox.VENDOR if oxigraph else env.VENDOR, "vendor"))
    if oxigraph:
        if initial:
            ox.verify_wheel()
            with zipfile.ZipFile(ox.WHEEL) as archive:
                lib = next(
                    k for k in archive.namelist() if k.endswith("/native/libclang.so")
                )
                dest = ROOT / "target/libclang.so"
                dest.write_bytes(archive.read(lib))
                files.append((dest, "libclang.so"))
        args.extend(
            [
                "-e",
                "LIBCLANG_PATH=/work",
                "-e",
                "BINDGEN_EXTRA_CLANG_ARGS=-isystem /usr/lib/gcc/x86_64-linux-gnu/12/include",
            ]
        )
        cfg += "[profile.release.package.oxrocksdb-sys]\nopt-level=1\n"
    cmd = (
        env.check_limits("embedded")
        + "tar xf -; mkdir -p .cargo tmp; export TMPDIR=/work/tmp; "
        + "printf %s "
        + shlex.quote(cfg)
        + " >.cargo/config.toml; "
        + "touch harness/src/*.rs; "
        + ("cd adapters/oxigraph; touch src/*.rs; " if oxigraph else "")
        + "rustc --version >&2; cargo build --offline --locked --release -j 3 >&2; "
        + "cat target/release/"
        + ("kg-oxigraph" if oxigraph else "kg-exp")
    )
    image = ox.BUILD if oxigraph else env.image("rust")
    temp = binary.with_suffix(".building")
    ox.send(args + [image, "-ec", cmd], files, temp)
    temp.replace(binary)
    binary.with_suffix(".key").write_text(key(oxigraph, binary), encoding="ascii")


def ensure(run, oxigraph):
    binary = OX if oxigraph else PG
    stamp = binary.with_suffix(".key")
    if (
        binary.exists()
        and stamp.exists()
        and stamp.read_text(encoding="ascii") == key(oxigraph, binary)
    ):
        return
    before = env.resources()
    env.check_space(before, before)
    with ox.scratch(run, "build") as volume:
        build(run, volume, oxigraph)
    env.check_space(before, env.resources())
