"""WKA-02 1.0.1. Append one segment to the audited 73% stop, with no new sample."""

import argparse
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
import sys
import time

from contract import VAULT, ROOT, check, dump, read, sha, live, trusted
from common import save, utc
import isolation
import launch as first

DIR = VAULT / "resume-90"
REG = DIR / "registration.json"
END = DIR / "end.json"
PREFIX = 194
NEXT = 193
WEEK = 90
TOKENS = 2_500_000
SECONDS = 14_400
SENT = 825
FIRST_SECONDS = 2854.296
FILES = ["RESUME.md", "resume.py", "test_resume.py"]
V1_SUM = "99bc2a9125f88df65a9c656a60669c5c48a24637490f480699381f03295de8c5"


def checked_v1():
    old = ROOT / "reports/WKA-02-start.sha256"
    check(sha(old.read_bytes()) == V1_SUM, "original pin")
    for line in old.read_text("ascii").splitlines():
        digest, path = line.split("  ")
        if path != "wka-02/README.md":
            check(sha((ROOT / path).read_bytes()) == digest, "initial method changed")


@contextmanager
def weekly_limit(limit):
    # The frozen client's preflight and audit both consult this single setting.
    saved = isolation.LIMIT
    try:
        isolation.LIMIT = limit
        yield
    finally:
        isolation.LIMIT = saved


def prefix(logs):
    check(len(logs) >= PREFIX, "short prefix")
    for i, (k, r) in enumerate(logs[:NEXT]):
        check(
            k == f"{i:04d}-1"
            and r["index"] == i
            and r["sent"]
            and r["completed"]
            and r["status"] == "ok"
            and 0 <= r["quota"] < 73,
            "historical issuance",
        )
    check(first.totals(logs[:NEXT])["tokens"] == 1_234_421, "original usage")
    key, tail = logs[NEXT]
    check(
        key == "0193-1"
        and tail["index"] == NEXT
        and tail["kind"] == "judge"
        and tail["status"] == "budget"
        and tail["quota"] == 73
        and tail["sent"] is False
        and tail["completed"] is False
        and tail["turn_ms"] == 0
        and tail["usage"] is None
        and not tail.get("session_sha")
        and not tail.get("submitted")
        and not tail.get("echo")
        and tail["answer_sha"] == sha(b"")
        and not tail["errors"]
        and not tail["items"],
        "uncertain first stop",
    )
    check(
        Counter(r["kind"] for _, r in logs[:NEXT])
        == {"probe": 2, "controls": 48, "judge": 143},
        "phases",
    )


def check_tail(logs):
    counts = Counter()
    sent = set()
    for n, (key, r) in enumerate(logs):
        i = r["index"]
        counts[i] += 1
        check(
            key == f"{i:04d}-{counts[i]}" and i not in sent,
            "duplicate or misnumbered attempt",
        )
        if n >= PREFIX:
            check(i >= NEXT and r["kind"] in ("judge", "dev"), "wrong continuation")
            if counts[i] > 1 and not (i == NEXT and counts[i] == 2):
                last = logs[n - 1][1]
                check(
                    counts[i] == (3 if i == NEXT else 2)
                    and last["index"] == i
                    and last["status"] == "meter"
                    and last["sent"] is False,
                    "invalid retry",
                )
            if r["sent"]:
                check(0 <= r["quota"] < WEEK, "weekly threshold")
            if r["status"] in first.OK:
                check(r["sent"] and r["completed"], "unconfirmed turn")
            elif n + 1 < len(logs):
                check(
                    r["status"] == "meter"
                    and not r["sent"]
                    and logs[n + 1][1]["index"] == i,
                    "continued through a stop",
                )
        if r["sent"]:
            sent.add(i)


def binding(logs):
    # Hash exact on-disk bytes, including the unsubmitted terminal attempt.
    entries = []
    for k, _ in logs[:PREFIX]:
        entries.append(
            [
                k,
                *[
                    sha(p.read_bytes())
                    for p in (
                        first.START / (k + ".json"),
                        first.LOG / (k + ".json"),
                        first.ANS / k,
                    )
                ],
            ]
        )
    fixed = [
        first.REGISTER,
        first.QUEUE,
        first.PROBE,
        VAULT / "probe-ok.json",
        VAULT / "evaluator" / "positions.json",
        VAULT / "evaluator" / "reference.json",
    ]
    return dict(
        files={p.relative_to(VAULT).as_posix(): sha(p.read_bytes()) for p in fixed},
        prefix=sha(dump(entries)),
        positions=NEXT,
        attempts=PREFIX,
        active_seconds=FIRST_SECONDS,
    )


def inspect(initial=False):
    """Check every reservation and response structurally. Return no answer content."""
    checked_v1()
    live()
    q = first.checked_queue()
    check(
        len(q) == 753
        and Counter(e["kind"] for e in q[NEXT:]) == {"judge": 12, "dev": 548},
        "plan",
    )
    for job in q:
        first.queue_data(job)
    recorded = read(first.REGISTER)
    check(
        sha((VAULT / "evaluator" / "positions.json").read_bytes()) == recorded["links"]
        and sha((VAULT / "evaluator" / "reference.json").read_bytes())
        == recorded["gold"],
        "reference drift",
    )
    logs = first.history()
    prefix(logs)
    check_tail(logs)
    base = binding(logs)
    span = (
        datetime.fromisoformat(logs[NEXT][1]["ended"])
        - datetime.fromisoformat(read(first.PROBE)["started"])
    ).total_seconds()
    check(span == FIRST_SECONDS, "first segment duration")
    if initial:
        check(
            not first.SEAL.exists()
            and not REG.exists()
            and not END.exists()
            and len(logs) == PREFIX,
            "already continued or sealed",
        )
    else:
        reg = read(REG)
        first.pinned(reg["code"])
        check(
            reg["base"] == base
            and reg["weekly_stop"] == WEEK
            and reg["grant"] == first.permit(),
            "continuation drift",
        )
    # Always replay the old records with the original limit. In the mixed audit
    # the digest and 73% check above still apply to every member of the prefix.
    with weekly_limit(73):
        for k, r in logs[:PREFIX]:
            job = q[r["index"]]
            isolation.audit(
                r,
                (first.ANS / k).read_bytes(),
                first.queue_data(job),
                job["kind"],
                job["credit"],
            )
    with weekly_limit(73 if initial else WEEK):
        checked, _, done = first.inventory(q)
    check(
        checked == logs and (not initial or done == set(range(NEXT))),
        "concurrent change",
    )
    return q, logs, base


def spent(d):
    return d["tokens"] + 24576 * d["missing_usage"]


def limit_reason(d, seconds):
    if d["sent"] >= SENT:
        return "calls"
    if spent(d) >= TOKENS:
        return "tokens"
    if seconds >= SECONDS:
        return "time"
    return None


def active(start, finish=None):
    end = datetime.fromisoformat(finish) if finish else datetime.now(timezone.utc)
    seconds = (end - datetime.fromisoformat(start)).total_seconds()
    check(seconds >= 0, "clock")
    return round(FIRST_SECONDS + seconds, 3)


def status():
    d = first.status()
    logs = first.history()
    started = read(REG)["started"] if REG.exists() else None
    stop = read(END) if END.exists() else None
    elapsed = (
        active(started, stop["ended"] if stop else None) if started else FIRST_SECONDS
    )
    cause = stop["reason"] if stop else None
    if not started:
        cause = "prior_weekly_limit" if logs else None
    elif first.SEAL.exists():
        d["stage"] = "sealed"
    elif stop:
        d["stage"] = (
            "stopped"
            if cause in ("weekly", "tokens", "time", "calls", "stop")
            else "paused"
        )
    elif len(logs) == PREFIX:
        d["stage"] = "judge"
    if (VAULT / "STOP").exists() or (DIR / "STOP").exists():
        d["stage"] = "stopped"
        cause = "stop"
    return dict(
        **d,
        weekly_stop=WEEK,
        weekly_used_percent=next(
            (r["quota"] for _, r in reversed(logs) if "quota" in r), None
        ),
        active_seconds=elapsed,
        remaining_tokens=max(0, TOKENS - spent(d)),
        stop_reason=cause,
    )


def attempt_key(i, try_no):
    return f"{i:04d}-{try_no+int(i==NEXT)}"


def issue(q, logs, reg, clock):
    seen = {r["session_sha"] for _, r in logs if r["sent"]}

    def limit():
        return limit_reason(first.totals(logs), clock())

    for i in range(NEXT, len(q)):
        job = q[i]
        raw = first.queue_data(job)

        def guard():
            live()
            check(
                not first.SEAL.exists()
                and not END.exists()
                and not (DIR / "STOP").exists(),
                "stop",
            )
            check(
                read(REG) == reg
                and sha(first.REGISTER.read_bytes())
                == reg["base"]["files"]["registration.json"]
                and first.permit() == reg["grant"],
                "registration or grant changed",
            )
            check(
                first.queue_data(job) == raw and not limit(), "input or budget changed"
            )

        for n in (1, 2):
            reason = limit()
            if reason:
                return reason
            guard()
            key = attempt_key(i, n)
            # No overwrite, especially for 0193-1. A crash between files leaves
            # an unmatched reservation and cannot trigger automatic re-issue.
            save(trusted(first.START / (key + ".json")), job)
            r, answer = isolation.attempt(raw, job["kind"], job["credit"], guard)
            r["index"] = i
            save(trusted(first.ANS / key), answer)
            tmp = trusted(DIR / (key + ".tmp"))
            save(tmp, r)
            trusted(first.LOG / (key + ".json")).hardlink_to(tmp)
            tmp.unlink()
            logs.append((key, r))
            print(
                i, job["kind"], r["status"], r.get("quota"), r["elapsed_ms"], flush=True
            )
            isolation.audit(r, answer, raw, job["kind"], job["credit"])
            if r["sent"]:
                check(r["session_sha"] not in seen, "duplicate session")
                seen.add(r["session_sha"])
            if r["status"] == "budget" and not r["sent"]:
                return "weekly"
            if r["status"] == "meter" and n == 1 and not r["sent"]:
                time.sleep(10)
                continue
            if r["status"] not in first.OK:
                return limit() or r["status"]
            check(r["sent"] and r["completed"], "unknown outcome")
            break
    return "complete"


def run():
    trusted(DIR)
    check(DIR.is_dir() and not (DIR / "STOP").exists(), "continuation folder")
    first.verify_cli()
    q, logs, base = inspect(initial=True)
    pin = first.freeze(FILES)
    check(isolation.LIMIT == 73, "prior configuration")
    reg = dict(
        base=base,
        weekly_stop=WEEK,
        code=pin,
        grant=first.permit(),
        started=utc(),
        pid=os.getpid(),
    )
    # Exclusive creation permits only one continuation worker.
    save(trusted(REG), reg)
    begin = time.monotonic()
    reason = "audit"
    try:
        with weekly_limit(WEEK):
            reason = issue(
                q, logs, reg, lambda: FIRST_SECONDS + (time.monotonic() - begin)
            )
            if reason == "complete":
                inspect()
                first.seal("complete")
    finally:
        if (VAULT / "STOP").exists() or (DIR / "STOP").exists():
            reason = "stop"
        save(
            trusted(END),
            dict(ended=utc(), reason=reason, registration=sha(REG.read_bytes())),
        )


def post(mode, reason=None):
    from archive import offline_guard

    sys.addaudithook(offline_guard)
    initial = not REG.exists()
    if not initial:
        check(END.exists(), "worker active")
    _, logs, _ = inspect(initial=initial)
    if initial:
        check(mode == "audit", "continuation not registered")
    else:
        end = read(END)
        check(end["registration"] == sha(REG.read_bytes()), "continuation seal")
        with weekly_limit(WEEK):
            if mode == "replay":
                import replay

                replay.replay()
            if mode == "seal":
                check(
                    end["reason"]
                    in ("weekly", "tokens", "time", "calls", "meter", "stop")
                    and not any(
                        r["sent"] and r["status"] not in first.OK for _, r in logs
                    ),
                    "manual audit needed",
                )
                expected = (
                    "meter"
                    if end["reason"] == "meter"
                    else "interrupted" if end["reason"] == "stop" else "budget"
                )
                check(expected == reason, "wrong stop reason")
                first.seal(reason)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    choices = parser.add_mutually_exclusive_group(required=True)
    for option in ("run", "status", "audit", "replay"):
        choices.add_argument("--" + option, action="store_true")
    choices.add_argument("--seal", choices=["meter", "interrupted", "budget"])
    args = parser.parse_args()
    if args.run:
        run()
    elif not args.status:
        post("replay" if args.replay else "seal" if args.seal else "audit", args.seal)
    print(json.dumps(status(), ensure_ascii=True))
