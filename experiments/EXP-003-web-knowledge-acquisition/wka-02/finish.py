"""Run exactly the remaining fixed WKA-02 positions, then seal and replay locally."""

import argparse
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
import sys
import time

from contract import ROOT, VAULT, check, dump, read, sha, live, trusted
from common import save, utc
import launch as pilot
import resume as prior
import isolation

DIR = VAULT / "finish"
REG = DIR / "registration.json"
END = DIR / "end.json"
PREV_LOGS = 386
NEXT = 385
SIZE = 753
WEEK = 90
DELAYS = (10, 30, 60, 120)
PREV_TIME = 5788.17
PREV_SUM = "6d619e3e09e68ad8526fc1797a28ceba6e5a128492929731bee816c4fda7e7dd"


class OriginalRelease:
    """The original report remains pinned to its exact bytes under a different name."""

    def __truediv__(self, path):
        if path == "reports/WKA-02.md":
            return ROOT / "reports/WKA-02-start.md"
        return ROOT / path


@contextmanager
def historical():
    original = prior.ROOT
    prior.ROOT = OriginalRelease()
    try:
        yield
    finally:
        prior.ROOT = original


def origins():
    with historical():
        prior.checked_v1()
        inv = ROOT / "reports/WKA-02-resume.sha256"
        check(sha(inv.read_bytes()) == PREV_SUM, "resume pin")
        for line in inv.read_text("ascii").splitlines():
            digest, path = line.split("  ")
            if path != "wka-02/README.md":
                check(sha((prior.ROOT / path).read_bytes()) == digest, "resume file")


def prefix(q, logs):
    previous = logs[:PREV_LOGS]
    prior.prefix(previous)
    prior.check_tail(previous)
    recorded = read(prior.REG)
    end = read(prior.END)
    pilot.pinned(recorded["code"])
    check(
        end["reason"] == "tokens"
        and end["registration"] == sha(prior.REG.read_bytes())
        and recorded["base"] == prior.binding(previous)
        and recorded["weekly_stop"] == WEEK
        and recorded["grant"] == pilot.permit()
        and prior.active(recorded["started"], end["ended"]) == PREV_TIME,
        "second registration",
    )
    check(
        pilot.totals(previous)
        == dict(
            attempts=386,
            sent=385,
            completed=385,
            ok=385,
            tokens=2506054,
            missing_usage=0,
        )
        and previous[-1][0] == "0384-1"
        and Counter(r["kind"] for _, r in previous if r["sent"])
        == {"probe": 2, "controls": 48, "judge": 155, "dev": 180},
        "incomplete prefix",
    )
    # Replay each historical record with its own gate.
    entries = []
    for n, (key, r) in enumerate(previous):
        job = q[r["index"]]
        paths = [
            pilot.START / (key + ".json"),
            pilot.LOG / (key + ".json"),
            pilot.ANS / key,
        ]
        with prior.weekly_limit(73 if n < prior.PREFIX else WEEK):
            isolation.audit(
                r,
                paths[2].read_bytes(),
                pilot.queue_data(job),
                job["kind"],
                job["credit"],
            )
        entries.append([key, *[sha(p.read_bytes()) for p in paths]])
    return dict(
        prefix=sha(dump(entries)),
        base=sha(pilot.REGISTER.read_bytes()),
        queue=sha(pilot.QUEUE.read_bytes()),
        continuation=sha(prior.REG.read_bytes()),
        stopped=sha(prior.END.read_bytes()),
        positions=NEXT,
        attempts=PREV_LOGS,
        active_seconds=PREV_TIME,
    )


def retryable(r):
    """Only transient preflight failures, and only with explicit proof of no dispatch."""
    if r["status"] not in ("meter", "setup", "timeout", "incomplete"):
        return False
    return (
        r["sent"] is False
        and r["completed"] is False
        and r["turn_ms"] == 0
        and r["usage"] is None
        and not r.get("submitted")
        and not r.get("echo")
        and not r.get("session_sha")
        and not r["items"]
        and not r["events"]
        and r["answer_sha"] == sha(b"")
        and r.get("quota", 0) < WEEK
        and (r["status"] == "timeout" or bool(r["errors"]))
        and set(r["errors"])
        <= {
            "RuntimeError",
            "OSError",
            "EOFError",
            "BrokenPipeError",
            "TimeoutError",
            "ConnectionResetError",
        }
    )


def check_tail(logs):
    i = NEXT
    turn = 1
    for pos, (key, r) in enumerate(logs):
        check(
            key == f"{i:04d}-{turn}"
            and r["index"] == i
            and i < SIZE
            and r["kind"] == "dev",
            "continuation order",
        )
        if r["sent"]:
            check(
                type(r.get("quota")) in (int, float) and 0 <= r["quota"] < WEEK,
                "weekly stop",
            )
        if r["status"] in pilot.OK:
            check(r["sent"] and r["completed"], "unconfirmed send")
            i += 1
            turn = 1
        elif pos < len(logs) - 1:
            check(turn <= len(DELAYS) and retryable(r), "unsafe retry")
            gap = datetime.fromisoformat(
                logs[pos + 1][1]["started"]
            ) - datetime.fromisoformat(r["ended"])
            check(gap.total_seconds() >= DELAYS[turn - 1] - 0.1, "backoff")
            turn += 1
    return i


def inspect(initial=False):
    origins()
    live()
    q = pilot.checked_queue()
    check(len(q) == SIZE and all(j["kind"] == "dev" for j in q[NEXT:]), "schedule")
    for j in q:
        pilot.queue_data(j)
    logs = pilot.history()
    base = prefix(q, logs)
    next_index = check_tail(logs[PREV_LOGS:])
    if initial:
        check(
            not pilot.SEAL.exists()
            and not REG.exists()
            and not END.exists()
            and len(logs) == PREV_LOGS,
            "already running or incomplete history",
        )
    else:
        reg = read(REG)
        pilot.pinned(reg["code"])
        check(
            reg["base"] == base
            and reg["grant"] == pilot.permit()
            and reg["weekly_stop"] == WEEK,
            "registration",
        )
    with prior.weekly_limit(WEEK):
        inventory, receipt, done = pilot.inventory(q)
    check(inventory == logs and done == set(range(next_index)), "unmatched history")
    if pilot.SEAL.exists():
        s = read(pilot.SEAL)
        check(
            s["registration"] == base["base"]
            and s["inventory"] == receipt
            and s["positions"] == next_index
            and s["plan"] == SIZE,
            "seal",
        )
    return q, logs, base


def stopped():
    return any(
        (p / "STOP").exists() or (p / "REVOKED").exists()
        for p in (prior.DIR, DIR, VAULT, VAULT.parent)
    )


def status():
    d = pilot.status()
    logs = pilot.history()
    started = read(REG)["started"] if REG.exists() else ""
    end = read(END) if END.exists() else {}
    reason = end.get("reason")
    if pilot.SEAL.exists():
        d["stage"] = "sealed"
    elif stopped():
        d["stage"] = "stopped"
        reason = "stop"
    elif end:
        d["stage"] = "stopped" if reason in ("stop", "weekly") else "paused"
    elif not started:
        d["stage"] = "stopped"
        reason = "prior_tokens"
    else:
        d["stage"] = "dev"
    elapsed = PREV_TIME
    if started:
        until = (
            datetime.fromisoformat(end["ended"]) if end else datetime.now(timezone.utc)
        )
        elapsed += (until - datetime.fromisoformat(started)).total_seconds()
    return dict(
        **d,
        weekly_stop=WEEK,
        weekly_used_percent=next(
            (r["quota"] for _, r in reversed(logs) if "quota" in r), None
        ),
        stop_reason=reason,
        active_seconds=round(elapsed, 3),
        remaining_tokens=None,
        token_limit=None,
    )


def pause(delay):
    for _ in range(delay):
        live()
        check(not stopped(), "stop")
        time.sleep(1)


def issue(q, logs, reg):
    sessions = {r["session_sha"] for _, r in logs if r["sent"]}
    for i in range(NEXT, SIZE):
        job = q[i]
        raw = pilot.queue_data(job)

        def guard():
            live()
            check(
                not stopped() and not END.exists() and not pilot.SEAL.exists(), "stop"
            )
            check(
                read(REG) == reg
                and reg["grant"] == pilot.permit()
                and reg["base"]["base"] == sha(pilot.REGISTER.read_bytes())
                and reg["base"]["queue"] == sha(pilot.QUEUE.read_bytes())
                and pilot.queue_data(job) == raw,
                "drift",
            )

        for n in range(1, len(DELAYS) + 2):
            guard()
            key = f"{i:04d}-{n}"
            save(trusted(pilot.START / (key + ".json")), job)
            r, answer = isolation.attempt(raw, job["kind"], job["credit"], guard)
            r["index"] = i
            save(trusted(pilot.ANS / key), answer)
            tmp = trusted(DIR / (key + ".tmp"))
            save(tmp, r)
            trusted(pilot.LOG / (key + ".json")).hardlink_to(tmp)
            tmp.unlink()
            logs.append((key, r))
            print(i, n, r["status"], r.get("quota"), r["elapsed_ms"], flush=True)
            isolation.audit(r, answer, raw, job["kind"], job["credit"])
            if r["sent"]:
                check(r["session_sha"] not in sessions, "reused session")
                sessions.add(r["session_sha"])
            if r["status"] == "budget" and not r["sent"]:
                return "weekly"
            if n <= len(DELAYS) and retryable(r):
                pause(DELAYS[n - 1])
                continue
            if r["status"] not in pilot.OK:
                return r["status"]
            check(r["sent"] and r["completed"], "incomplete")
            break
    return "complete"


def run():
    check(trusted(DIR).is_dir() and not stopped(), "stop or missing directory")
    pilot.verify_cli()
    q, logs, base = inspect(initial=True)
    pin = pilot.freeze(["FINISH.md", "finish.py", "test_finish.py"])
    reg = dict(
        base=base,
        weekly_stop=WEEK,
        code=pin,
        grant=pilot.permit(),
        started=utc(),
        pid=os.getpid(),
    )
    save(trusted(REG), reg)
    reason = "audit"
    try:
        with prior.weekly_limit(WEEK):
            reason = issue(q, logs, reg)
            if reason == "complete":
                reason = "audit"
                inspect()
                pilot.seal("complete")
                reason = "complete"
    finally:
        if stopped():
            reason = "stop"
        save(
            trusted(END),
            dict(ended=utc(), reason=reason, registration=sha(REG.read_bytes())),
        )


def offline(mode):
    from archive import offline_guard

    sys.addaudithook(offline_guard)
    initial = not REG.exists()
    if not initial:
        check(
            END.exists() and read(END)["registration"] == sha(REG.read_bytes()),
            "worker active or changed",
        )
    _, logs, _ = inspect(initial=initial)
    with prior.weekly_limit(WEEK):
        if mode == "seal":
            check(
                not initial
                and read(END)["reason"] == "weekly"
                and logs[-1][1]["status"] == "budget"
                and not logs[-1][1]["sent"],
                "partial seal requires verified quota stop",
            )
            pilot.seal("budget")
        if mode == "replay":
            import replay

            replay.replay()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    choices = parser.add_mutually_exclusive_group(required=True)
    for op in ("status", "audit", "replay", "run", "seal", "verify"):
        choices.add_argument("--" + op, action="store_true")
    args = parser.parse_args()
    if args.verify:
        import verify

        origins()
        with historical():
            verify.main()
    else:
        if args.run:
            run()
        elif not args.status:
            offline("replay" if args.replay else "seal" if args.seal else "audit")
        print(json.dumps(status(), ensure_ascii=True))
