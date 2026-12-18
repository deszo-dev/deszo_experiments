"""Only --probe and --run issue model calls. The worker sees no labels."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import secrets
import subprocess
import time

from contract import (
    ROOT,
    LOCAL,
    VAULT,
    check,
    dump,
    envelope,
    live,
    load,
    read,
    sha,
    trusted,
)
from common import save, utc
from isolation import attempt, audit, verify_cli

LOG = VAULT / "log"
START = VAULT / "reserved"
ANS = VAULT / "answers"
PROBE = VAULT / "probe.json"
QUEUE = VAULT / "queue.json"
REGISTER = VAULT / "registration.json"
SEAL = VAULT / "seal.json"
OK = {"ok", "schema", "overflow"}
PROBE_FILES = "launch.py contract.py isolation.py fiction.py decision.schema.json assessor.txt prompt.txt PROTOCOL.md".split()


def freeze(files):
    rev = (
        subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT).decode().strip()
    )
    result = {}
    for f in files:
        name = "wka-02/" + f
        buf = subprocess.check_output(["git", "show", rev + ":./" + name], cwd=ROOT)
        check(buf == (ROOT / name).read_bytes(), "uncommitted " + f)
        result[name] = sha(buf)
    check_public()
    return dict(revision=rev, files=result)


def check_public():
    for name, digest in (
        (
            "wka-01-pilot/freeze.sha256",
            "54e5dbc421883a9c746b462f18660214e62fda9a56d9c1e8b13ccbeacc1f574d",
        ),
        (
            "reports/WKA-01-PILOT.sha256",
            "1738b8977c70de29348bafaa656da09449dbab466d85a334c1e0ddf3c119c059",
        ),
        (
            "wka-01b/manifest.json",
            "c20398932c77a23110065e717ff11604380e7ebd5384faf8c00c5a38d606008b",
        ),
    ):
        check(sha((ROOT / name).read_bytes()) == digest, "public pin")
    for line in (ROOT / "wka-01-pilot/freeze.sha256").read_text("ascii").splitlines():
        digest, name = line.split()
        check(sha((ROOT / name).read_bytes()) == digest, "pilot file")


def pinned(f):
    check_public()
    for name, digest in f["files"].items():
        check(sha((ROOT / name).read_bytes()) == digest, "method drift")


def permit():
    """Recheck the live development grant, manifest and dispatcher before release."""
    import common

    common.VAULT = LOCAL / "wka-01-pilot"
    common.RELEASE = LOCAL / "wka-01b/releases/ru-facts-v2"
    import schedule

    check(schedule.VAULT == common.VAULT, "wrong source")
    return sha(dump(schedule.live()))


def history():
    return [(p.stem, read(p)) for p in sorted(LOG.glob("*.json"))]


def totals(logs):
    return dict(
        attempts=len(logs),
        sent=sum(r["sent"] for _, r in logs),
        completed=sum(r["completed"] for _, r in logs),
        ok=sum(r["status"] == "ok" for _, r in logs),
        tokens=sum(r["usage"]["totalTokens"] for _, r in logs if r.get("usage")),
        missing_usage=sum(r["sent"] and not r["usage"] for _, r in logs),
    )


def status():
    logs = history()
    data = totals(logs)
    stage = "preparing"
    if PROBE.exists():
        stage = "probe"
    if (VAULT / "probe-ok.json").exists():
        stage = "probe-passed"
    if REGISTER.exists():
        stage = "registered"
    if logs and logs[-1][1]["kind"] != "probe":
        stage = logs[-1][1]["kind"]
    running = len(list(START.glob("*.json"))) - len(logs)
    if logs and logs[-1][1]["status"] not in OK:
        stage = "paused"
    if (VAULT / "STOP").exists():
        stage = "stopped"
    if SEAL.exists():
        stage = "sealed"
    return dict(
        stage=stage,
        in_flight=running,
        **data,
        by_phase=Counter(r["kind"] for _, r in logs if r["sent"]),
        last=logs[-1][1]["status"] if logs else None,
        last_event=logs[-1][1]["ended"] if logs else None,
        planned=len(read(QUEUE)) + 2 if QUEUE.exists() else None,
    )


def bound(raw, kind, credit=""):
    p = load(raw)
    return dict(
        kind=kind,
        hash=sha(raw),
        version=p["version"],
        digest=p["digest"],
        credit=credit,
    )


def queue_data(job):
    raw = (VAULT / "inputs" / job["hash"]).read_bytes()
    check(job == bound(raw, job["kind"], job["credit"]), "queue binding")
    check(
        raw
        == envelope(
            load(raw),
            version=job["version"],
            digest=job["digest"],
            credit=job["credit"],
        ),
        "input drift",
    )
    return raw


def write_once(path, raw):
    if not path.exists():
        save(trusted(path), raw)
    check(path.read_bytes() == raw, "input drift")


def guard():
    live()
    check(not SEAL.exists(), "sealed")
    elapsed = (
        datetime.now(timezone.utc) - datetime.fromisoformat(read(PROBE)["started"])
    ).total_seconds()
    check(0 <= elapsed < 14400, "time budget")


def probe_queue():
    from fiction import probes

    if not PROBE.exists():
        marker = secrets.token_hex(12)
        hidden = secrets.token_hex(12)
        inputs = []
        for p in probes(marker):
            raw = envelope(p, version=p["version"], digest=p["digest"])
            job = bound(raw, "probe")
            inputs.append(job)
            write_once(VAULT / "inputs" / job["hash"], raw)
        save(
            trusted(PROBE),
            dict(
                started=utc(),
                marker=marker,
                hidden=hidden,
                queue=inputs,
                **freeze(PROBE_FILES),
            ),
        )
    info = read(PROBE)
    pinned(info)
    return info["queue"]


def verify_probe():
    data = read(PROBE)
    ids = set()
    inv = []
    for i, job in enumerate(data["queue"]):
        raw = queue_data(job)
        rows = [(n, r) for n, r in history() if r["index"] == i and r["sent"]]
        check(len(rows) == 1, "probe not issued")
        k, r = rows[0]
        answer = (ANS / k).read_bytes()
        check(audit(r, answer, raw, "probe", "") is not None, "probe outcome")
        check(
            data["hidden"].encode() not in raw + answer
            and (i == 0 or data["marker"].encode() not in raw + answer),
            "probe leak",
        )
        ids.add(r["session_sha"])
        inv.append(sha(dump(r)))
    check(len(ids) == 2, "session reuse")
    return inv


def checked_queue():
    registration = read(REGISTER)
    pinned(registration)
    check(
        verify_probe() == read(VAULT / "probe-ok.json") == registration["probes"],
        "isolation",
    )
    check(
        sha(QUEUE.read_bytes()) == registration["queue"]
        and permit() == registration["permit"],
        "schedule grant",
    )
    return read(PROBE)["queue"] + read(QUEUE)


def inventory(q):
    logs = history()
    keys = {k for k, _ in logs}
    for folder in (ANS, START):
        check(
            {p.stem for p in folder.iterdir()} == keys, "unfinished or unknown attempt"
        )
    completed = set()
    sessions = set()
    receipt = []
    for k, r in logs:
        i = r["index"]
        check(i == len(completed), "order")
        job = q[i]
        check(read(START / (k + ".json")) == job, "reservation")
        answer = (ANS / k).read_bytes()
        audit(r, answer, queue_data(job), job["kind"], job["credit"])
        if r["sent"]:
            check(r["session_sha"] not in sessions, "session reuse")
            sessions.add(r["session_sha"])
        if r["status"] in OK:
            completed.add(i)
        receipt.append([k, sha(dump(r)), sha(answer), sha(dump(job))])
    return logs, receipt, completed


def run(probe):
    trusted(VAULT)
    live()
    check(not SEAL.exists(), "sealed")
    for folder in (ANS, START, LOG):
        trusted(folder).mkdir(exist_ok=True)
    verify_cli()
    q = probe_queue() if probe else checked_queue()
    logs, _, completed = inventory(q)
    check(not logs or logs[-1][1]["status"] in OK, "stopped attempts need audit")
    for i, job in enumerate(q):
        if i in completed:
            continue
        raw = queue_data(job)

        def gate():
            guard()
            if job["kind"] in ("judge", "dev"):
                check(permit() == read(REGISTER)["permit"], "grant drift")
            check(queue_data(job) == raw, "drift")

        for n in (1, 2):
            gate()
            unit = totals(logs)
            check(
                unit["sent"] < 825
                and unit["tokens"] + 24576 * unit["missing_usage"] < 2500000,
                "budget",
            )
            key = f"{i:04d}-{n}"
            save(trusted(START / (key + ".json")), job)
            r, answer = attempt(raw, job["kind"], job["credit"], gate)
            r["index"] = i
            save(trusted(ANS / key), answer)
            save(trusted(LOG / (key + ".json")), r)
            logs.append((key, r))
            print(
                i, job["kind"], r["status"], r.get("quota"), r["elapsed_ms"], flush=True
            )
            audit(r, answer, raw, job["kind"], job["credit"])
            if r["status"] == "meter" and not r["sent"] and n == 1:
                time.sleep(10)
                continue
            check(r["status"] in OK, "paused before next request")
            break
    if probe:
        save(trusted(VAULT / "probe-ok.json"), verify_probe())
    else:
        seal("complete")


def seal(reason):
    q = checked_queue()
    logs, receipt, done = inventory(q)
    check((len(done) == len(q)) == (reason == "complete"), "wrong seal")
    check(
        not any(r["status"] == "isolation" for _, r in logs), "isolation audit required"
    )
    save(
        trusted(SEAL),
        dict(
            reason=reason,
            registration=sha(REGISTER.read_bytes()),
            inventory=receipt,
            finished=utc(),
            positions=len(done),
            plan=len(q),
        ),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    flag = parser.add_mutually_exclusive_group(required=True)
    for arg in ("status", "probe", "run"):
        flag.add_argument("--" + arg, action="store_true")
    flag.add_argument("--seal", choices=["budget", "meter", "interrupted", "transport"])
    args = parser.parse_args()
    if args.probe or args.run:
        run(args.probe)
    elif args.seal:
        seal(args.seal)
    print(json.dumps(status(), ensure_ascii=True))
