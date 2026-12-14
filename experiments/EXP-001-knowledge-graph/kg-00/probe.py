"""KG-00 only. Read public metadata OR inspect local binaries and cgroups."""

import argparse
import hashlib
import io
import json
import subprocess
import tarfile
import tomllib
import urllib.request
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERSIONS = json.loads((HERE / "versions.json").read_text(encoding="utf-8"))
ENV = json.loads((HERE / "plan.json").read_text(encoding="utf-8"))["environment"]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": "DESZO-EXP001-version-audit/1.0"})
    with urllib.request.urlopen(request, timeout=45) as response:
        return response.read(8 * 1024 * 1024)


def sources():
    for name in ("postgres", "rust", "neo4j", "graphdb"):
        pin = VERSIONS[name]
        repo, tag = pin["image"].split(":")
        url = f"https://hub.docker.com/v2/repositories/{repo}/tags/{tag}"
        hub = json.loads(fetch(url))
        manifests = [
            m["digest"]
            for m in hub["images"]
            if f"{m['os']}/{m['architecture']}" == VERSIONS["platform"]
        ]
        require(
            hub["digest"] == pin["index"] and manifests == [pin["manifest"]],
            f"{name}: registry drift, retain original pin and investigate",
        )
        print(name, pin["image"], pin["manifest"], flush=True)

    for name, algorithm in (("age", "sha512"), ("oxigraph", "sha256")):
        pin = VERSIONS[name]
        if name == "age":
            upstream = fetch(pin["url"] + ".sha512").decode().split()[0]
        else:
            meta = json.loads(fetch(pin["source"]))["version"]
            require(not meta["yanked"] and meta["license"] == pin["license"], name)
            upstream = meta["checksum"]
        data = fetch(pin["url"])
        require(
            hashlib.new(algorithm, data).hexdigest() == pin[algorithm] == upstream,
            f"{name}: checksum mismatch",
        )
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            version = pin["version"]
            if name == "age":
                prefix = f"apache-age-{version}/"
                control = archive.extractfile(prefix + "age.control").read().decode()
                require(f"default_version = '{version}'" in control, name)
                require(b"Apache License" in archive.extractfile(prefix + "LICENSE").read(), name)
            else:
                manifest = archive.extractfile(f"oxigraph-{version}/Cargo.toml")
                package = tomllib.load(manifest)["package"]
                require(
                    package["version"] == version and package["rust-version"] == pin["rust_min"], name
                )
        print(name, version, len(data), algorithm, "OK", flush=True)


def local(context):
    docker = ["docker", "--context", context]

    def output(*args):
        return subprocess.check_output([*docker, *args], text=True, timeout=45).strip()

    host = output("context", "inspect", context, "--format", "{{.Endpoints.docker.Host}}")
    require(host.startswith(("npipe:////./pipe/", "unix:///")), "local Docker context required")
    info = json.loads(output("info", "--format", "{{json .}}"))
    require(info["OSType"] == "linux" and info["CgroupVersion"] == "2", "Linux cgroup v2 required")
    print(context, info["ServerVersion"], info["NCPU"], info["MemTotal"], info["Driver"], flush=True)
    run = uuid.uuid4().hex
    for key, role, user, command in (
        ("postgres", "db", "postgres", "postgres --version"),
        ("rust", "harness", "65534:65534", "rustc -V && cargo -V"),
    ):
        pin = VERSIONS[key]
        image = pin["image"] + "@" + pin["index"]
        limit = ENV["allocation"][role]
        memory = str(limit["memory_mib"] * 1024**2)
        mounts = (
            ["--tmpfs", "/var/lib/postgresql/data:rw,noexec,nosuid,size=16m"]
            if key == "postgres"
            else []
        )
        probe = (
            "set -eu; test $(id -u) -ne 0; cd /sys/fs/cgroup; "
            "cat cpu.max memory.max memory.swap.max pids.max; " + command
        )
        lines = output(
            "run",
            "--rm",
            "--pull=never",
            "--platform",
            ENV["platform"],
            "--label",
            "io.deszo.project=exp001-kg00",
            "--label",
            "io.deszo.run=" + run,
            "--label",
            "io.deszo.retention=ephemeral",
            "--network=none",
            "--read-only",
            "--user",
            user,
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--log-driver=none",
            "--pids-limit=64",
            "--cpus",
            str(limit["vcpu"]),
            "--memory",
            memory,
            "--memory-swap",
            memory,
            *mounts,
            "--entrypoint",
            "sh",
            image,
            "-c",
            probe,
        ).splitlines()
        print(key, *lines, sep=" | ", flush=True)
        quota, period = map(int, lines[0].split())
        require(
            quota == period * limit["vcpu"] and lines[1:4] == [memory, "0", "64"],
            f"{key}: ineffective cgroup limit",
        )
        binaries = ["postgres (PostgreSQL)"] if key == "postgres" else ["rustc", "cargo"]
        require(
            len(lines[4:]) == len(binaries)
            and all(
                line.split()[: len(binary.split()) + 1] == [*binary.split(), pin["version"]]
                for binary, line in zip(binaries, lines[4:])
            ),
            f"{key}: unexpected binary version",
        )
    require(not output("ps", "-aq", "--filter", "label=io.deszo.run=" + run), "unexpected container")
    print("ephemeral containers remaining: 0")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--sources", action="store_true", help="online, no image pulls")
    group.add_argument("--docker", metavar="CONTEXT", help="local, offline, --pull=never")
    options = parser.parse_args()
    if options.sources:
        sources()
    else:
        local(options.docker)
