"""Shared paths, limits and stable identifiers. Run in wda-01/."""

import sys, json, hashlib, datetime
from pathlib import Path

BASE = Path(__file__).resolve().parent
LOCAL = BASE / ".local"
sys.path.insert(0, str(LOCAL / "py"))
RUST = LOCAL / "target/debug/wda-transport.exe"
BROWSER = LOCAL / "browser/Scripts/python.exe"
FIX = BASE / "fixtures"
MiB = 1024 * 1024
CAP = 65536
UA = "WDA01"
HEAD = {
    "User-Agent": UA + "/0.1 public document verification",
    "Accept": "text/html,application/pdf,*/*;q=0.1",
    "Accept-Language": "ru,en;q=0.8",
    "Accept-Encoding": "identity",
    "Cache-Control": "no-cache",
    "Connection": "close",
}
ALLOW = "content-length content-type content-encoding transfer-encoding location last-modified etag retry-after".split()
REDIR = (301, 302, 303, 307, 308)
LM = "Sun, 01 Nov 2026 09:00:00 GMT"


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(
        timespec="milliseconds"
    )


def sha(b):
    return hashlib.sha256(b).hexdigest()


def signature(b):
    return dict(bytes=len(b), sha256=sha(b))


def dump(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def save(p, obj):
    Path(p).write_text(dump(obj) + "\n", encoding="utf8", newline="\n")


def read(p):
    return json.loads(Path(p).read_text(encoding="utf8"))


def rows(p):
    return [json.loads(s) for s in Path(p).read_text(encoding="utf8").splitlines()]


def write(p, items):
    Path(p).write_text(
        "".join(dump(x) + "\n" for x in items), encoding="utf8", newline="\n"
    )


def info(p):
    return signature(Path(p).read_bytes())


def pinned():
    return {p.name: sha(p.read_bytes()) for p in sorted(FIX.iterdir())}
