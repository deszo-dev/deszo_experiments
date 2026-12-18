"""Read only named dev members, pin the source stamp and deny ambient I/O on replay."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

HERE = Path(__file__).resolve().parent
EXP = HERE.parent
LOCAL = Path(os.environ.get("WKA_LOCAL", EXP / ".local")).absolute()
VAULT = LOCAL / "wka-01d"
RELEASE = LOCAL / "wka-01c/releases/ru-facts-v3"
CANDIDATE = "ru-facts-v4-dev"
VERSION = "1.0.0"
STAMP = VAULT / "source.json"
CUT = "2026-12-16"
SOURCE = {
    "wka-01d/PROTOCOL.md": "ce79669b0bd17819c1b34aaaf1400066e3775e98d02d9e840241005a7c972368",
    "reports/WKA-01D-plan.md": "d21f4beafb1b8f3c02ea8b1d9673b5da0e2a46de0ae2b3c5301bb5c2665d8318",
    "reports/WKA-01C.sha256": "71b64889e4bc07b06f6f8ef29c8eee7673bd90b3407f7f71b80d759997411454",
    "wka-01c/manifest.json": "c2765f124767e2baa534c5c20dca8f0d71273f22dad60ba48aad456f4cdfee63",
}
ALLOWED = {
    "dispatcher/schedule.json",
    "dispatcher/attribution.json",
    *(
        f"evaluator/{name}.json"
        for name in (
            "records",
            "blocks",
            "review",
            "decisions",
            "selection",
            "conflicts",
        )
    ),
}
LABELS = ("supported", "refuted", "insufficient")


def check(ok, message):
    if not ok:
        raise ValueError(message)


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def dump(obj):
    return json.dumps(
        obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def load(raw):
    def unique(pairs):
        data = dict(pairs)
        check(len(data) == len(pairs), "duplicate field")
        return data

    return json.loads(
        raw,
        object_pairs_hook=unique,
        parse_constant=lambda _: check(False, "nonfinite"),
    )


def read(path):
    return load(path.read_bytes())


def save(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as f:
        f.write(obj if isinstance(obj, bytes) else dump(obj) + b"\n")


def secure(path):
    """Reject redirects including Win32 directory junctions."""
    check(path.resolve() == path.absolute() and not path.is_symlink(), "redirect")
    if os.name == "nt":
        check(
            not path.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT,
            "reparse point",
        )
    return path


def live():
    for path in (
        LOCAL,
        LOCAL / "wka-01a",
        LOCAL / "wka-01b",
        LOCAL / "wka-01c",
        RELEASE.parent,
        RELEASE,
        VAULT,
    ):
        if path not in (LOCAL / "wka-01a", LOCAL / "wka-01b"):
            check(secure(path).is_dir(), "missing protected directory")
        check(
            not any((path / name).exists() for name in ("STOP", "REVOKED")),
            "stopped or revoked",
        )


def permitted(name):
    return name in ALLOWED or bool(re.fullmatch(r"input/[a-f0-9]{32}\.json", name))


def source(freeze=False):
    live()
    for name, expected in SOURCE.items():
        check(
            sha((EXP / name).read_bytes()) == expected,
            "registered public bytes changed",
        )
    raw = secure(RELEASE / "manifest.json").read_bytes()
    check(
        secure(RELEASE / "seal.sha256").read_bytes() == (sha(raw) + "\n").encode(),
        "broken seal",
    )
    manifest = load(raw)
    known = read(EXP / "wka-01c/manifest.json")
    meta = manifest["meta"]
    check(
        all(known.get(k) == v for k, v in meta.items())
        and meta["access"] == "dev"
        and meta["status"] == "PILOT ONLY"
        and meta["release"] == "ru-facts-v3"
        and meta["tasks"] == 418
        and meta["documents"] == 55
        and meta["families"] == 28
        and meta["requests"] == 941
        and meta["closed_scored"] == 0,
        "wrong release",
    )
    members = {
        name: digest for name, digest in manifest["files"].items() if permitted(name)
    }
    check(
        ALLOWED <= members.keys() and len(members) == 941 + len(ALLOWED),
        "dev inventory",
    )
    stamp = dict(
        release=meta["release"],
        source=sha(raw),
        members=sha(dump(members)),
        rules=SOURCE,
    )
    if freeze:
        save(STAMP, stamp)
    check(read(secure(STAMP)) == stamp, "changed source lock")
    return members


def member(members, name):
    check(permitted(name) and name in members, "member outside dev")
    path = RELEASE / name
    secure(path.parent)
    check(path.stat().st_nlink == 1, "linked source file")
    raw = secure(path).read_bytes()
    check(sha(raw) == members[name], "member drift")
    return raw


def offline(event, args):
    if event.startswith(
        (
            "socket.",
            "http.client.",
            "urllib.",
            "subprocess.",
            "os.system",
            "os.spawn",
            "os.exec",
        )
    ):
        raise PermissionError("offline only")


if __name__ == "__main__":
    sys.addaudithook(offline)
    check(sys.argv[1:] in [[], ["--freeze"]], "usage: guard.py [--freeze]")
    index = source(bool(sys.argv[1:]))
    for name in index:
        member(index, name)
    print("Dev allowlist verified:", len(index), "members")
