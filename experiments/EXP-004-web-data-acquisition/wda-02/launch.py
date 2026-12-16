"""Host-side launch and independent Docker configuration receipt. No published ports."""
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns
import json
import shutil
import subprocess
import sys
import uuid

from fixtures import HERE, OLD

TAG = "deszo-exp004-wda02:0.2"


def docker(*args):
    return subprocess.check_output(["docker", *args], encoding="utf-8").strip()


def launch(phase, *adapters):
    assert phase in ("environment", "controls", "measure")
    assert docker("context", "show") == "desktop-linux"
    image = json.loads(docker("image", "inspect", TAG))[0]
    if phase != "environment":
        env = json.loads((HERE/"environment.json").read_text())
        assert env["image"] == image["Id"]
        subprocess.run([sys.executable, "-B", "-S", "freeze.py", "check"], check=True)
        subprocess.run([sys.executable, "-B", "-S", "-m", "unittest", "discover"], check=True)
    with TemporaryDirectory(prefix="wda02-") as folder:
        root = Path(folder)
        dest = root/"wda-02"
        dest.mkdir()
        for pattern in ("*.py", "*.json"):
            for p in HERE.glob(pattern):
                shutil.copyfile(p, dest/p.name)
        for path in ("robots_policy.py", "fixtures/sample.pdf", "fixtures/table.dat",
                     "fixtures/update.dat", "fixtures/root.dat", "fixtures/row.dat", "results/wda-03.jsonl"):
            target = root/"wda-01"/path
            target.parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(OLD/path, target)
        out = HERE/"results"
        out.mkdir(exist_ok=True)
        uid = uuid.uuid4().hex
        cmd = ["create", "--rm", "--init", "--read-only", "--network", "none", "--user", "10001:10001",
               "--cap-drop=ALL", "--security-opt=no-new-privileges", "--shm-size=256m",
               "--tmpfs=/tmp:rw,nosuid,nodev,size=512m,mode=1777", "--pids-limit=256",
               "--memory=2g", "--cpus=2", "--log-opt=max-size=8m", "--log-opt=max-file=2",
               "--label=io.deszo.project=EXP-004-WDA-02", "--label=io.deszo.retention=ephemeral",
               "--label=io.deszo.run="+uid, "--mount", f"type=bind,source={root},target=/lab,readonly",
               "--mount", f"type=bind,source={out},target=/out",
               image["Id"], "python", "-B", "run.py", phase, *adapters]
        cid = docker(*cmd)
        meta = json.loads(docker("inspect", cid))[0]
        host = meta["HostConfig"]
        assert meta["Id"] == cid and meta["Config"]["Labels"]["io.deszo.run"] == uid
        assert host["NetworkMode"] == "none" and not host["PortBindings"] and not host["Privileged"]
        assert host["ReadonlyRootfs"] and [s.upper() for s in host["CapDrop"]] == ["ALL"]
        assert {p["Destination"]: p["RW"] for p in meta["Mounts"] if p["Type"] == "bind"} == {
            "/lab": False, "/out": True}
        receipt = dict(id=cid, labels=meta["Config"]["Labels"], phase=phase, adapters=list(adapters),
                       image=meta["Image"], host={k: host[k] for k in ("NetworkMode", "ReadonlyRootfs",
                       "AutoRemove", "Privileged", "CapDrop", "SecurityOpt", "Memory", "NanoCpus",
                       "PidsLimit", "ShmSize", "Tmpfs", "PortBindings")})
        start = perf_counter_ns()
        proc = subprocess.run(["docker", "start", "-a", cid],
                              stdout=subprocess.PIPE if phase == "environment" else None)
        receipt.update(status=proc.returncode, elapsed_us=(perf_counter_ns()-start)//1000)
        if phase == "environment":
            proc.check_returncode()
            env = json.loads(proc.stdout.splitlines()[-1])
            env.update(image=image["Id"], image_bytes=image["Size"], engine=docker("version", "--format",
                       "{{.Server.Version}}"), context=docker("context", "show"), smoke=receipt,
                       engine_id=docker("info", "--format", "{{.ID}}"))
            path = HERE/"environment.json"
            with path.open("x", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(env, sort_keys=True, indent=2)+"\n")
        else:
            with (out/"containers.jsonl").open("ab") as f:
                f.write((json.dumps(receipt, sort_keys=True)+"\n").encode())
            proc.check_returncode()


if __name__ == "__main__":
    launch(*sys.argv[1:])
