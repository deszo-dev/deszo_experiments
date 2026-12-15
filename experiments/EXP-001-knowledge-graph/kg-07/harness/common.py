"""Stable local storage: no private material is published by default."""

import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

KG = Path(__file__).resolve().parents[1]
ROOT = KG.parent
PRIVATE = ROOT / "runs/local/kg-07"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return json.dumps(
        obj, ensure_ascii=False, sort_keys=True, allow_nan=False, separators=(",", ":")
    ).encode()


def digest(obj):
    return sha(encode(obj))


def read(path):
    return json.loads(Path(path).read_bytes())


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def git(*args):
    return subprocess.check_output(
        ["git", *args], cwd=ROOT, text=True, encoding="utf8"
    ).strip()


def create(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as f:
        f.write(data)
    return sha(data)


def save(path, obj):
    return create(path, encode(obj) + b"\n")


def local_run(name):
    p = PRIVATE / name
    require(
        p.resolve().parent == PRIVATE.resolve() and not p.exists(),
        "invalid or reused run path",
    )
    git("check-ignore", "--", str(p.relative_to(ROOT) / "test.json"))
    p.mkdir(parents=True)
    return p


PLAN = read(KG / "plan-v1.json")
TASKS = read(KG / "tasks.json")
