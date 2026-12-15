"""A fresh process reopens SQLite using credential-free, previously verified projections."""

import json
from pathlib import Path
import sys
from dataclasses import asdict
import subprocess


def confirm_restart(db, past, current, other, new, original, other_status, new_status):
    packet = dict(
        db=str(db),
        identities=[asdict(i) for i in (past, current, other, new)],
        snapshots=[asdict(s) for s in (original, other_status, new_status)],
    )
    r = subprocess.run(
        [sys.executable, "-I", "-B", str(Path(__file__).resolve())],
        input=json.dumps(packet).encode(),
        capture_output=True,
        timeout=25,
    )
    if r.returncode != 0:
        raise RuntimeError("worker_unavailable")
    return json.loads(r.stdout)


def inspect():
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from delegation import Delegations, Identity, Status

    packet = json.load(sys.stdin)
    path = Path(packet["db"])
    if path.name != "approved.sqlite" or not path.is_file():
        raise ValueError("missing_store")
    subjects = [Identity(**obj) for obj in packet["identities"]]
    known = {s["instance"]: Status(**s) for s in packet["snapshots"]}
    asked = []

    def lookup(i):
        asked.append(i.instance)
        return known[i.instance]

    # Even a stale positive status must never reactivate a local tombstone.
    other = Delegations(path, lookup, {subjects[0].client: "chat"})
    observed = [other.read(item) for item in subjects]
    print(
        json.dumps(
            dict(
                decisions=observed,
                only_live_lookups=asked == [s.instance for s in subjects[2:]],
            )
        )
    )


if __name__ == "__main__":
    inspect()
