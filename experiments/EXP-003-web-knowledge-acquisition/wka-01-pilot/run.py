"""Only --pilot and --continue-run send dev requests. No evaluator or key access."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
from datetime import datetime
import subprocess
import threading
import time

from common import (
    HERE,
    ROOT,
    VAULT,
    SCHEMA,
    check,
    dump,
    read,
    save,
    sha,
    utc,
    parse,
    packet,
)
from schedule import approved, live, request_for, PLAN, ACCESS
from controls import run as controls, audit_synthetic
from evaluate import locate
import transport

RUN = VAULT / "dev"
FREEZE = RUN / "registration.json"
PILOT = RUN / "pilot.json"
SEAL = RUN / "seal.json"
LOG = RUN / "attempts"
ANS = RUN / "answers"
RESERVED = RUN / "started"
PAUSE = threading.Event()
LIMIT = 2850000
MAX_ATTEMPTS = 365
RETRY = {"timeout", "transport"}
STOP = {"isolation", "guard", "budget"}
FILES = "common.py schedule.py transport.py run.py controls.py evaluate.py synthetic.py prompt.txt result.schema.json PROTOCOL.md".split()


def sources():
    paths = [HERE / p for p in FILES] + [
        ROOT / "wka-00/client.py",
        ROOT / "wka-01b/reader.py",
        ROOT / "wka-01b/schema.json",
    ]
    return {p.relative_to(ROOT).as_posix(): sha(p.read_bytes()) for p in paths}


def revision():
    return (
        subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT).decode().strip()
    )


def register(synthetic):
    controls()
    audit_synthetic(VAULT / "synthetic" / synthetic)
    approved()
    check(not FREEZE.exists(), "already registered")
    rev = revision()
    for p, digest in sources().items():
        raw = subprocess.check_output(["git", "show", rev + ":./" + p], cwd=ROOT)
        check(sha(raw) == digest, "source not committed")
    save(
        FREEZE,
        dict(
            revision=rev,
            sources=sources(),
            synthetic=synthetic,
            cli=transport.version(),
            plan=sha(PLAN.read_bytes()),
            permission=sha(ACCESS.read_bytes()),
            time=utc(),
        ),
    )


def registration():
    f = read(FREEZE)
    check(
        f["sources"] == sources()
        and f["plan"] == sha(PLAN.read_bytes())
        and f["permission"] == sha(ACCESS.read_bytes()),
        "registration drift",
    )
    audit_synthetic(VAULT / "synthetic" / f["synthetic"])
    return f


def attempts(name):
    paths = sorted(LOG.glob(name + "-*.json"))
    records = [read(p) for p in paths]
    check(
        [r["attempt"] for r in records] == list(range(1, len(records) + 1))
        and len(records) <= 2
        and (len(records) < 2 or records[0]["status"] in RETRY),
        "attempt order",
    )
    return records


def jobs(plan):
    for g in plan:
        for m in g["order"]:
            for job in g["calls"][m]:
                yield g, job


def technical(g, job, allowed):
    raw = request_for(job, allowed)
    req = packet(raw)
    history = attempts(job["name"])
    answer = None
    for r in history:
        key = r["name"] + "-" + str(r["attempt"])
        check(
            r["name"] == job["name"]
            and r["mode"] == job["mode"]
            and r["group"] == g["group"]
            and r["request_sha"] == job["sha"]
            and r["schema_sha"] == sha(dump(SCHEMA)),
            "provenance",
        )
        start = read(RESERVED / (key + ".json"))
        check(
            start["sha"] == job["sha"] and start["attempt"] == r["attempt"],
            "start record",
        )
        buf = (ANS / key).read_bytes()
        prompt = (HERE / "prompt.txt").read_text("utf8")
        if g["series"] != "F":
            prompt += "\nАтрибуция материала, только для сведения. " + g["credit"]
        check(
            r["answer_sha"] == sha(buf)
            and r["prompt_sha"] == sha(prompt.encode())
            and r["status"] == transport.classify(r, raw, buf),
            "attempt drift",
        )
        check(r["status"] not in ("isolation", "guard"), "invalid series")
        if r["sent"]:
            cfg = r["config"]
            check(
                not any(
                    cfg[k]
                    for k in (
                        "enabled",
                        "configured_mcp",
                        "unexpected_mcp",
                        "tools",
                        "environment",
                        "network",
                        "standalone",
                        "local_host",
                    )
                )
                and cfg["mode"] == "disabled"
                and cfg["auth"] == "chatgpt"
                and cfg["provider"] == "openai"
                and r["model"] == transport.MODEL
                and r["effort"] == transport.EFFORT
                and all(
                    t in ("userMessage", "agentMessage", "reasoning")
                    for _, t in r["items"]
                ),
                "isolation",
            )
        if r["completed"]:
            check(
                r["sent"]
                and r["echo"] == job["sha"]
                and r["events"]["turn/completed"] == 1,
                "echo",
            )
        if r["usage"]:
            u = r["usage"]
            check(
                u["inputTokens"] + u["outputTokens"] == u["totalTokens"]
                and 0 <= u["cachedInputTokens"] <= u["inputTokens"]
                and 0 <= u["reasoningOutputTokens"] <= u["outputTokens"],
                "counters",
            )
        if r["status"] == "ok":
            answer = parse(buf, req)
    return history, answer, locate(req, answer, g["sha"]) if answer else {}


def inventory(plan, allowed):
    calls = []
    seen = set()
    names = set()
    for g, job in jobs(plan):
        history, _, hits = technical(g, job, allowed)
        for r in history:
            key = r["name"] + "-" + str(r["attempt"])
            names.add(key)
            if r["sent"]:
                check(r["session_sha"] not in seen, "reused session")
                seen.add(r["session_sha"])
            calls.append(
                [
                    key,
                    sha((LOG / (key + ".json")).read_bytes()),
                    r["answer_sha"],
                    sha(dump(hits)),
                    sha((RESERVED / (key + ".json")).read_bytes()),
                ]
            )
    for folder in (LOG, RESERVED, ANS):
        check(
            {p.stem for p in folder.iterdir()} == names, "unfinished or unknown attempt"
        )
    return dict(
        registration=sha(FREEZE.read_bytes()),
        attempts=calls,
        pilot=sha(PILOT.read_bytes()) if PILOT.exists() else None,
    )


def totals():
    records = [read(p) for p in LOG.glob("*.json")]
    tokens = sum(
        r["usage"]["totalTokens"] if r.get("usage") else 24576 if r["sent"] else 0
        for r in records
    )
    return records, tokens


def dispatch(plan, allowed, pilot):
    check(not SEAL.exists(), "sealed")
    registration()
    transport.version()
    check(pilot or PILOT.exists(), "first two sets required")
    started = time.monotonic()
    for folder in (LOG, RESERVED, ANS):
        folder.mkdir(parents=True, exist_ok=True)
    inventory(plan, allowed)
    records, spent = totals()
    check(not any(r["status"] in STOP for r in records), "stopped")
    check(not pilot or not PILOT.exists(), "already passed")
    lock = threading.Lock()
    count = len(records)

    def guard():
        if PAUSE.is_set():
            raise transport.BudgetStop
        check(not SEAL.exists(), "sealed")
        live()
        check(
            sha(ACCESS.read_bytes()) == read(FREEZE)["permission"]
            and sha(PLAN.read_bytes()) == read(FREEZE)["plan"],
            "access changed",
        )

    def send(item):
        nonlocal spent, count
        g, job = item
        name = job["name"]
        past = attempts(name)
        if past and (len(past) == 2 or past[-1]["status"] not in RETRY):
            return
        for n in range(len(past) + 1, 3):
            if PAUSE.is_set():
                return
            try:
                guard()
            except transport.BudgetStop:
                return
            raw = request_for(job, allowed)
            key = name + "-" + str(n)
            with lock:
                if spent >= LIMIT or count >= MAX_ATTEMPTS:
                    PAUSE.set()
                    return
                count += 1
                save(
                    RESERVED / (key + ".json"),
                    dict(sha=job["sha"], attempt=n, time=utc()),
                )

            def before_send():
                guard()
                check(request_for(job, allowed) == raw, "last-byte check")

            r, buf = transport.one(
                raw, g["credit"] if g["series"] != "F" else "", before_send, n
            )
            r.update(name=name, group=g["group"], mode=job["mode"], series=g["series"])
            save(ANS / key, buf)
            save(LOG / (key + ".json"), r)
            with lock:
                spent += (
                    r["usage"]["totalTokens"]
                    if r["usage"]
                    else 24576
                    if r["sent"]
                    else 0
                )
                if r["status"] in STOP or any(
                    e in ("rate limit", "usage_limit", "unauthorized")
                    for e in r["errors"]
                ):
                    PAUSE.set()
                print(
                    utc(),
                    g["series"],
                    job["mode"],
                    n,
                    r["status"],
                    r["elapsed"],
                    r.get("quota"),
                    spent,
                    r["errors"],
                    flush=True,
                )
            if r["status"] not in RETRY or PAUSE.is_set():
                break
            time.sleep(3)

    # Wave boundaries are fixed; no use of model contents for selection or stopping.
    waves = (
        [plan[:2]]
        if pilot
        else [
            plan[i : min(i + 4, hi)]
            for lo, hi in [(2, 10), (10, 17), (17, 56), (56, 92)]
            for i in range(lo, hi, 4)
        ]
    )
    with ThreadPoolExecutor(max_workers=4) as pool:
        for wave in waves:
            records, spent = totals()
            if PAUSE.is_set() or spent >= LIMIT or len(records) >= MAX_ATTEMPTS:
                break
            if (
                datetime.fromisoformat(utc())
                - datetime.fromisoformat(read(FREEZE)["time"])
            ).total_seconds() > 14400:
                break
            for phase in range(2):
                pending = [
                    (g, j)
                    for g in wave
                    if phase < len(g["order"])
                    for j in g["calls"][g["order"][phase]]
                ]
                list(pool.map(send, pending))
                if PAUSE.is_set():
                    break
    journal = inventory(plan, allowed)
    if pilot:
        for g, j in jobs(plan[:2]):
            rows = attempts(j["name"])
            check(
                rows
                and rows[-1]["status"] == "ok"
                and rows[-1]["usage"]
                and rows[-1]["window"] == 62259
                and rows[-1]["messages"] == 1,
                "pilot transport",
            )
        save(PILOT, dict(time=utc(), calls=len(journal["attempts"]), tokens=spent))
    print(
        "stage seconds",
        round(time.monotonic() - started, 3),
        len(journal["attempts"]),
        spent,
    )


def seal(plan, allowed, reason):
    registration()
    index = inventory(plan, allowed)
    missing = sum(not attempts(j["name"]) for _, j in jobs(plan))
    check(not missing or reason, "state partial reason")
    save(SEAL, dict(inventory=index, reason=reason, missing=missing, time=utc()))
    print("sealed", len(index["attempts"]), "attempts", missing, "unattempted")


def main():
    p = argparse.ArgumentParser()
    args = p.add_mutually_exclusive_group(required=True)
    args.add_argument("--register", metavar="SYNTHETIC")
    args.add_argument("--pilot", action="store_true")
    args.add_argument("--continue-run", action="store_true")
    args.add_argument("--status", action="store_true")
    args.add_argument("--seal", nargs="?", const="")
    opt = p.parse_args()
    if opt.register:
        register(opt.register)
        return
    if opt.status:
        rows, spent = totals()
        print(
            len(rows),
            Counter(r["status"] for r in rows),
            spent,
            "tokens/reserve",
            "quota",
            max((r.get("quota", 0) for r in rows), default=None),
            "sealed",
            SEAL.exists(),
        )
        return
    plan, allowed = approved()
    if opt.seal is not None:
        seal(plan, allowed, opt.seal)
    else:
        dispatch(plan, allowed, opt.pilot)


if __name__ == "__main__":
    main()
