"""Canonical JSON bytes are shared by the live tools and the offline auditor."""

import gzip
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FIELDS = ("model", "metric_raw", "quantity", "unit", "year", "notes")
VERSION = "data-scrape/0.1.0"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def dump(obj):
    return json.dumps(
        obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def input_hash(name):
    data = (ROOT / name).read_bytes()
    if name in ("../reports/WDA-04-plan.md", "../DOCUMENT_HANDOFF.md"):
        data = data.replace(b"\r\n", b"\n")
    return sha(data)


def load(name):
    f = Path(name)
    b = f.read_bytes()
    return json.loads(gzip.decompress(b) if f.suffix == ".gz" else b)


def save(name, obj):
    f = Path(name)
    f.parent.mkdir(parents=True, exist_ok=True)
    b = dump(obj) + b"\n"
    f.write_bytes(gzip.compress(b, mtime=0) if f.suffix == ".gz" else b)


def lines(name):
    return list(map(json.loads, Path(name).read_bytes().splitlines()))


def offline():
    events = []

    def guard(event, args):
        if event in (
            "socket.connect",
            "socket.sendto",
            "socket.sendmsg",
            "socket.bind",
            "socket.getaddrinfo",
            "socket.gethostbyname",
            "socket.gethostbyaddr",
            "subprocess.Popen",
            "os.system",
            "os.spawn",
            "os.startfile",
            "os.exec",
        ):
            events.append(event)
            raise PermissionError("offline")

    sys.addaudithook(guard)
    return events
