"""Shared, parser-free laboratory wire format."""

import gzip
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OLD = ROOT.parent / "wda-03"


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def encode(obj):
    return json.dumps(
        obj, separators=(",", ":"), ensure_ascii=False, sort_keys=True, allow_nan=False
    ).encode()


def load(path):
    data = Path(path).read_bytes()
    return json.loads(gzip.decompress(data) if str(path).endswith(".gz") else data)


def save(path, obj):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    data = encode(obj) + b"\n"
    p.write_bytes(gzip.compress(data, mtime=0) if p.suffix == ".gz" else data)


def jsonl(rows):
    return b"".join(encode(v) + b"\n" for v in rows)


def lines(path):
    return [json.loads(b) for b in Path(path).read_bytes().splitlines()]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(path):
    return sha(Path(path).read_bytes())


def resolve(base, ref):
    base = Path(base).resolve()
    path = (base / ref).resolve()
    check(path.is_relative_to(base), "invalid_path")
    return path


def name(r):
    return "/".join((r["document_id"], r["version_id"], r["representation"]["id"]))


def identity(r):
    p = r["representation"]
    return sha(
        encode(
            [
                r["version_id"],
                p["producer"],
                p["settings"],
                p["sha256"],
                r["blocks"],
                r["pages"],
            ]
        )
    )
