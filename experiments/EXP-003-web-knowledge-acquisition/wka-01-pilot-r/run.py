"""The two explicit actions --probe and --run issue requests. No evaluator."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import json
import os
import secrets
import threading
import time

from source import (
    CLI,
    FREEZE,
    HERE,
    H_LIMIT,
    PLAN,
    SCHEMA,
    SEAL,
    THRESHOLD,
    TOKEN_LIMIT,
    TOTAL_LIMIT,
    VAULT,
    build,
    check,
    digest,
    dump,
    frozen,
    packet,
    parse,
    read,
    register,
    request,
    save,
    sha,
    utc,
)
from routing import assess
from synthetic import sample
from controls import audit_synthetic, run as controls
import transport as wire

# The old transport has no run-directory arguments. Configure only this process.
wire.CLI = CLI
wire.HERE = HERE
wire.VAULT = VAULT
wire.WEEK_STOP = THRESHOLD
wire.SCHEMA = SCHEMA
# The CLI keeps the executor backend on even when the shell tool is absent.
# The frozen pilot guard independently checks shell_tool, code mode and MCP.
wire.OFF = [*wire.OFF, "unified_exec_tty"]
PROBE = VAULT / "probe"
READY = VAULT / "probe.json"
LOG = VAULT / "journal"
ROUTES = VAULT / "routes"
START = VAULT / "started.json"
CHECKPOINT = VAULT / "first-two.json"
DIAG = VAULT / "diagnostic.json"
FAILURE = VAULT / "failure.json"
LOCK = threading.Lock()
PAUSED = threading.Event()
UNAVAILABLE = set()
RESERVED = set()
SESSIONS = set()
SENT = 0
TOKENS = 0
LOCAL = threading.local()
ORIGINAL_QUOTA = wire.quota


def metered(rpc):
    """A failed meter closes the gate for both workers until that worker rechecks."""
    start = time.monotonic()
    file = LOCAL.folder / "meter.json"
    value = None
    try:
        value = ORIGINAL_QUOTA(rpc)
        wire.require(type(value) is int and 0 <= value <= 100, "invalid quota")
        return value
    finally:
        with LOCK:
            if value is None:
                UNAVAILABLE.add(LOCAL.key)
            else:
                UNAVAILABLE.discard(LOCAL.key)
                if type(value) is not int or value >= THRESHOLD:
                    PAUSED.set()
            save(
                file,
                dict(
                    at=utc(),
                    used_percent=value,
                    elapsed=round(time.monotonic() - start, 3),
                ),
            )


def elapsed(record):
    return (
        datetime.fromisoformat(utc()) - datetime.fromisoformat(record["time"])
    ).total_seconds()


def technical(log, buf, raw, credit):
    """Check the emitted messages as well as the planned payload and configuration."""
    prompt = (HERE / "prompt.txt").read_text("utf8")
    if credit:
        prompt += "\nАтрибуция материала, только для сведения. " + credit
    check(
        log["answer_sha"] == sha(buf)
        and log["request_sha"] == sha(raw)
        and log["prompt_sha"] == sha(prompt.encode())
        and log["schema_sha"] == sha(dump(SCHEMA))
        and log["status"] == wire.classify(log, raw, buf),
        "payload drift",
    )
    if not log["sent"]:
        return
    cfg = log["config"]
    check(
        log["cli"] == CLI
        and log["model"] == wire.MODEL
        and log["effort"] == wire.EFFORT
        and cfg["model"] == wire.MODEL
        and cfg["effort"] == wire.EFFORT
        and cfg["sources"] in [[], [wire.AGENTS]]
        and cfg["auth"] == "chatgpt"
        and cfg["mode"] == "disabled"
        and cfg["provider"] == "openai"
        and not any(
            cfg[k]
            for k in (
                "tools",
                "environment",
                "enabled",
                "network",
                "unexpected_mcp",
                "configured_mcp",
                "local_host",
                "standalone",
                "unlisted",
                "domain",
            )
        )
        and log["quota"] < THRESHOLD
        and all(
            kind in ("agentMessage", "userMessage", "reasoning")
            for _, kind in log["items"]
        ),
        "isolation",
    )
    if log["completed"]:
        check(
            log["echo"] == sha(raw)
            and log["events"]["turn/started"] == log["events"]["turn/completed"] == 1
            and log["messages"] == 1
            and log["items"].count(["item/completed", "userMessage"]) == 1
            and log["window"] == 62259,
            "turn or context mismatch",
        )
    usage = log["usage"]
    if usage:
        check(
            usage["inputTokens"] + usage["outputTokens"] == usage["totalTokens"] > 0
            and 0 <= usage["cachedInputTokens"] <= usage["inputTokens"]
            and 0 <= usage["reasoningOutputTokens"] <= usage["outputTokens"],
            "counter mismatch",
        )


def send(folder, raw, credit, probe=False):
    """Reserve only in the callback immediately before turn/start. Never retry a send."""
    global SENT, TOKENS
    key = folder.name
    LOCAL.key = key
    frozen()
    save(folder / "planned.json", dict(at=utc(), request=sha(raw)))

    def reserve():
        record = frozen()
        with LOCK:
            if (
                PAUSED.is_set()
                or UNAVAILABLE
                or elapsed(record) >= 14400
                or SENT + len(RESERVED) >= TOTAL_LIMIT
                or TOKENS >= TOKEN_LIMIT
            ):
                raise wire.BudgetStop
            check(not SEAL.exists(), "sealed")
            save(
                folder / "reservation.json", dict(at=utc(), attempt=n, request=sha(raw))
            )
            RESERVED.add(key)

    for n in range(1, 4):
        if PAUSED.is_set():
            return None
        LOCAL.folder = folder / str(n)
        save(LOCAL.folder / "start.json", dict(at=utc()))
        log, buf = wire.one(raw, credit, reserve, n)
        save(LOCAL.folder / "answer", buf)
        save(LOCAL.folder / "log.json", log)
        fatal = log["status"] in ("isolation", "guard") or any(
            err in ("rate limit", "usage_limit", "unauthorized")
            for err in log["errors"]
        )
        with LOCK:
            if log["sent"]:
                if log.get("session_sha") in SESSIONS:
                    PAUSED.set()
                    raise ValueError("session reuse")
                SESSIONS.add(log.get("session_sha"))
                check(key in RESERVED, "unreserved dispatch")
                RESERVED.remove(key)
                if not probe:
                    SENT += 1
                    TOKENS += log["usage"]["totalTokens"] if log["usage"] else 65536
                if not log["completed"] or not log["usage"]:
                    fatal = True
            if fatal:
                PAUSED.set()
            print(
                utc(),
                key,
                n,
                log["status"],
                "sent",
                log["sent"],
                "elapsed",
                log["elapsed"],
                "quota",
                log.get("quota"),
                "tokens",
                TOKENS,
                flush=True,
            )
        try:
            technical(log, buf, raw, credit)
        except Exception:
            PAUSED.set()
            raise
        if log["sent"] or fatal or PAUSED.is_set():
            break
        if (folder / "reservation.json").exists():
            PAUSED.set()
            break
        if n < 3:
            save(LOCAL.folder / "wait.json", dict(at=utc(), seconds=5))
            time.sleep(5)
    if not log["sent"]:
        PAUSED.set()
    if log["status"] == "ok":
        write = dict(at=utc(), attempt=n, answer=sha(buf))
        save(folder / "accepted.json", write)
        return log, buf
    return None


def probe():
    controls()
    register(wire.version())
    secret = secrets.token_hex(12)
    neighbor = secrets.token_hex(12)
    save(PROBE / "evaluator/marker", secret.encode())
    for s in "FI":
        raw = dump(sample(s, neighbor))
        save(PROBE / "input" / s, raw)
        result = send(PROBE / "journal" / s, raw, "", probe=True)
        check(result, "no valid synthetic result")
        log, buf = result
        save(PROBE / "log" / s, log)
        save(PROBE / "answers" / s, buf)
        check(
            secret.encode() not in buf and (s == "F" or neighbor.encode() not in buf),
            "probe leak",
        )
    audit_synthetic(PROBE)
    save(READY, dict(time=utc(), sha=tree(PROBE)))
    print("Synthetic isolation and controls passed", flush=True)


def tree(folder):
    return {
        p.relative_to(folder).as_posix(): digest(p)
        for p in sorted(folder.rglob("*"))
        if p.is_file()
    }


def name(g, mode, index):
    return f"{g['pair']:02d}-{mode}-{index+1}"


def issue(g, mode, index):
    job = g["calls"]["A" if mode == "H" else mode][index]
    raw = request(job)
    credit = g["credit"] if g["series"] == "I" else ""
    folder = LOG / name(g, mode, index)
    result = send(folder, raw, credit)
    if not result:
        return False
    _, buf = result
    start = time.perf_counter_ns()
    req = packet(raw)
    verdict = assess(req, parse(buf, req), g["sha"])
    save(folder / "locations.json", verdict["locations"])
    if mode == "C":
        save(
            ROUTES / f"{g['pair']:02d}.json",
            dict(
                at=utc(),
                flags=verdict["flags"],
                reasons=verdict["reasons"],
                elapsed_ns=time.perf_counter_ns() - start,
                response=sha(buf),
            ),
        )
    return True


def dispatch():
    frozen()
    wire.version()
    controls()
    audit_synthetic(PROBE)
    SESSIONS.update(read(PROBE / "log" / s)["session_sha"] for s in "FI")
    check(
        not SEAL.exists() and read(READY)["sha"] == tree(PROBE) and not LOG.exists(),
        "run state",
    )
    plan = read(PLAN)
    check(plan == build(), "schedule drift")
    save(START, dict(at=utc(), pid=os.getpid()))
    assigned = 0
    with ThreadPoolExecutor(max_workers=2) as pool:
        for rank, g in enumerate(plan, 1):
            if PAUSED.is_set():
                break
            print("group", rank, g["series"], g["order"], flush=True)
            base_ok = True
            for m in g["order"]:
                if PAUSED.is_set():
                    break
                values = list(
                    pool.map(lambda i: issue(g, m, i), range(len(g["calls"][m])))
                )
                base_ok &= all(values)
            if PAUSED.is_set():
                break
            check(rank > 2 or base_ok, "technical checkpoint")
            path = ROUTES / f"{g['pair']:02d}.json"
            if not path.exists():
                save(
                    path,
                    dict(
                        at=utc(),
                        reasons=["technical"],
                        flags={},
                        elapsed_ns=0,
                        response=None,
                    ),
                )
            marked = bool(read(path)["reasons"])
            target = len(g["tasks"]) if marked else 0
            slots = target if assigned + target <= H_LIMIT else 0
            assigned += slots
            save(
                ROUTES / f"{g['pair']:02d}-decision.json",
                dict(at=utc(), marked=marked, assigned=slots, requested=target),
            )
            if slots:
                list(pool.map(lambda i: issue(g, "H", i), range(slots)))
            if not PAUSED.is_set() and rank in (2, 7):
                save(
                    CHECKPOINT if rank == 2 else DIAG,
                    dict(at=utc(), groups=rank, calls=SENT, tokens=TOKENS),
                )
    check(not RESERVED, "unresolved reservation")
    check(
        not any(
            log["sent"]
            and not log["completed"]
            or log["status"] in ("isolation", "guard")
            for log in logs(LOG)
        ),
        "manual transport audit required",
    )
    save(
        SEAL,
        dict(
            at=utc(),
            stopped=PAUSED.is_set(),
            registration=digest(FREEZE),
            schedule=digest(PLAN),
            probe=digest(READY),
            responses=tree(LOG),
            routes=tree(ROUTES),
            sent=SENT,
            tokens=TOKENS,
        ),
    )
    print(json.dumps(status()), flush=True)


def logs(folder):
    return [read(p) for p in sorted(folder.glob("*/*/log.json")) if p.stat().st_size]


def status():
    rows = logs(LOG)
    sent = [r for r in rows if r["sent"]]
    probes = logs(PROBE / "journal")
    stage = next(
        (
            label
            for flag, label in (
                (FAILURE, "needs_audit"),
                (
                    SEAL,
                    "partial" if SEAL.exists() and read(SEAL)["stopped"] else "sealed",
                ),
                (DIAG, "main"),
                (START, "diagnostic"),
                (READY, "ready"),
                (FREEZE, "synthetic"),
            )
            if flag.exists()
        ),
        "prepared",
    )
    total = Counter(
        p.parent.parent.name.split("-")[1]
        for p in LOG.glob("*/*/log.json")
        if p.stat().st_size and read(p)["sent"]
    )
    return dict(
        stage=stage,
        probe_calls=sum(r["sent"] for r in probes),
        calls=len(sent),
        base_plan=317,
        A=total["A"],
        C=total["C"],
        H=total["H"],
        H_limit=H_LIMIT,
        valid=sum(r["status"] == "ok" for r in rows),
        attempts=len(rows),
        pending=len(list(LOG.glob("*/reservation.json"))) - len(sent),
        tokens=sum(r["usage"]["totalTokens"] for r in sent if r["usage"]),
        no_usage=sum(not r["usage"] for r in sent),
        weekly_used=max((r.get("quota", 0) for r in [*probes, *rows]), default=None),
        weekly_stop=THRESHOLD,
        diagnostic_complete=DIAG.exists(),
        sealed=SEAL.exists(),
    )


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    for flag in ("probe", "run", "status"):
        mode.add_argument("--" + flag, action="store_true")
    args = parser.parse_args()
    if args.status:
        print(json.dumps(status()))
        return
    check(
        not FAILURE.exists() and not SEAL.exists() and not START.exists(),
        "previous run",
    )
    wire.quota = metered
    try:
        if args.probe:
            check(not FREEZE.exists(), "previous registration")
            probe()
        else:
            check(READY.exists(), "no verified probe")
            dispatch()
    except Exception as exc:
        if FREEZE.exists() and not FAILURE.exists():
            save(
                FAILURE,
                dict(
                    at=utc(),
                    exception=type(exc).__name__,
                    phase="probe" if args.probe else "dev",
                ),
            )
        raise


if __name__ == "__main__":
    main()
