"""Prepare the pinned Apache AGE extension for the same PostgreSQL image as B1."""

import hashlib
import subprocess
import tarfile
import urllib.request

from harness import isolated as env, oxbuild

AGE = env.PINS["age"]
CACHE = env.ROOT / "target/age"
ARCHIVE = CACHE / "compiled.tar"
SIGNER = "429306038E35AC054DBB4B5826B6CD9DCD5B0045"
PACKAGES = {
    "pg.deb": (
        "https://apt.postgresql.org/pub/repos/apt/pool/main/p/postgresql-17/postgresql-server-dev-17_17.12-1.pgdg12%2B1_amd64.deb",
        "034130e1e54d1d4d2ce8bbf6c31598e1b6645abb194af6f422b23fc4b2733c07",
    ),
    "bison.deb": (
        "https://deb.debian.org/debian/pool/main/b/bison/bison_3.8.2+dfsg-1+b1_amd64.deb",
        "a414afd7519c53bfa33415ba5b951bc8b4906877004c49723ffda50a6033c3e8",
    ),
    "flex.deb": (
        "https://deb.debian.org/debian/pool/main/f/flex/flex_2.6.4-8.2_amd64.deb",
        "da3fd55dbb6aff4f7b3187580813e0ef707d0c596402e37c8fd144df60003636",
    ),
}
FILES = {
    "age.tar.gz": AGE["url"],
    "age.asc": AGE["url"] + ".asc",
    "KEYS": "https://downloads.apache.org/age/KEYS",
    **{name: url for name, (url, _) in PACKAGES.items()},
}


def prepare():
    CACHE.mkdir(parents=True, exist_ok=True)
    for name, url in FILES.items():
        file = CACHE / name
        if not file.is_file():
            with urllib.request.urlopen(url, timeout=90) as response:
                file.write_bytes(response.read())
    verify()


def verify():
    if hashlib.sha512((CACHE / "age.tar.gz").read_bytes()).hexdigest() != AGE["sha512"]:
        raise ValueError("AGE source checksum")
    for name, (_, checksum) in PACKAGES.items():
        if hashlib.sha256((CACHE / name).read_bytes()).hexdigest() != checksum:
            raise ValueError(f"Unexpected package {name}")


def build(run):
    verify()
    with (CACHE / "pgxs.tar").open("wb") as out:
        subprocess.run(
            env.container(run, "pgxs")
            + [
                "--user",
                "postgres",
                env.image("postgres"),
                "-ec",
                "cd /; tar cf - usr/lib/postgresql/17/lib/pgxs usr/lib/postgresql/17/bin/pg_config",
            ],
            check=True,
            stdout=out,
        )
    cmd = (
        env.check_limits("embedded")
        + f"""
    mkdir stage; cd stage; tar xf -
    export GNUPGHOME=/work/stage/keyring
    mkdir -m 700 "$GNUPGHOME"
    gpg --batch --quiet --import KEYS
    gpg --status-fd 1 --batch --verify age.asc age.tar.gz >status
    grep -F 'VALIDSIG {SIGNER} ' status >&2
    tar xf pgxs.tar; tar xzf age.tar.gz
    for p in *.deb; do dpkg-deb -x "$p" .; done
    export PATH=/work/stage/usr/bin:$PATH BISON_PKGDATADIR=/work/stage/usr/share/bison TMPDIR=/work
    pg=/work/stage/usr/lib/postgresql/17/bin/pg_config
    "$pg" --version >&2
    "$pg" --version | grep -F 'PostgreSQL {env.PINS["postgres"]["version"]} ' >/dev/null
    cd apache-age-{AGE["version"]}
    make -s -j3 PG_CONFIG="$pg" with_llvm=no BISON=/work/stage/usr/bin/bison FLEX=/work/stage/usr/bin/flex CC=gcc >&2
    tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf - age.so age--{AGE["version"]}.sql age.control LICENSE NOTICE
    """
    )
    with oxbuild.scratch(run, "compile") as volume:
        oxbuild.send(
            oxbuild.base(run, "compile", volume)
            + ["--user", "65534:65534", "-i", oxbuild.BUILD, "-ec", cmd],
            [(CACHE / p, p) for p in [*FILES, "pgxs.tar"]],
            ARCHIVE,
        )
    return metadata()


def metadata():
    with tarfile.open(ARCHIVE) as tar:
        hashes = {
            f: hashlib.sha256(tar.extractfile(f).read()).hexdigest()
            for f in tar.getnames()
        }
    return dict(
        signer=SIGNER,
        source=AGE,
        builder=oxbuild.BUILD,
        packages=PACKAGES,
        files=hashes,
    )


if __name__ == "__main__":
    import sys

    if sys.argv[1:] != ["--prepare"]:
        sys.exit("python -m harness.agebuild --prepare")
    prepare()
    env.host()
    start = env.resources()
    env.check_space(start, start)
    print(build("exp001-kg03-" + oxbuild.run_id().split("-")[-1]))
    env.check_space(start, env.resources())
