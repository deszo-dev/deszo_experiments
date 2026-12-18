"""Shared paths and primitives. No network or reading private files at import."""

import os
import sys
from pathlib import Path
from datetime import datetime, timezone

HERE = Path(__file__).resolve().parent
EXP = HERE.parent
REPORTS = EXP / "reports"
LOCAL = Path(os.environ.get("WKA_LOCAL", EXP / ".local")).resolve()
ROOT = LOCAL / "wka-01c"
V2 = LOCAL / "wka-01b/releases/ru-facts-v2"
sys.path.insert(0, str(EXP / "wka-01b"))

from prepare import (  # noqa: E402,F401
    check,
    dump,
    get,
    put,
    sha,
    group,
    CUT,
    opaque,
    proof,
    excerpt,
)


def now():
    return datetime.now(timezone.utc).isoformat()


def sealed():
    check(not (ROOT / "REVOKED").exists(), "access withdrawn")
    start = get(ROOT / "start.json")
    check(
        sha((HERE / "PROTOCOL.md").read_bytes()) == start["protocol"],
        "protocol changed",
    )
    for name, digest in start["hashes"].items():
        path = (LOCAL / name).resolve()
        check(
            LOCAL in path.parents and sha(path.read_bytes()) == digest, "input changed"
        )
    keys = {
        name: (ROOT / name).read_bytes()
        for name in ("aliases", "order", "generation", "canary")
    }
    check(
        len(set(keys.values())) == 4 and all(len(k) == 32 for k in keys.values()),
        "key separation",
    )
    return keys


def archive():
    sealed()
    m = V2 / "manifest.json"
    check(sha(m.read_bytes()) == (V2 / "seal.sha256").read_text().strip(), "seal")
    for name, digest in get(m)["files"].items():
        check(sha((V2 / name).read_bytes()) == digest, "v2 bytes")
    return get(V2 / "evaluator/records.json")


def offline(event, args):
    if event.startswith(("socket.", "http.client.", "urllib.")):
        raise PermissionError("offline verification")
