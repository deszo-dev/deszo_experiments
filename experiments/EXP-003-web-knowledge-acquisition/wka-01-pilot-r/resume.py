"""Budget-only continuation of the exact sealed development queue. No evaluator."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import subprocess
import sys
import time

import source as s
import run
import verify
from source import check, digest, read, save, sha, utc

LIMIT = 90
SEG = s.VAULT / "segment-02"
REG = SEG / "registration.json"
SEAL = SEG / "seal.json"
FAILURE = SEG / "failure.json"
LOG = SEG / "journal"
ROUTES = SEG / "routes"
PREVIOUS = run.LOG
FLAGS = run.ROUTES
APPENDIX = s.HERE / "continuation"
BEFORE = "9f87747fab81c0d2d9ae6cd360dd3088dcd7d87217bb2ba578c9720947999c99"
FIRST = Counter(A=120, C=30, H=31)
BUDGET = {"30-A-3", "30-A-4"}
PLANNED = {"30-A-5", "30-A-6"}


def bindings():
    sources = [
        Path(__file__).resolve(),
        APPENDIX / "PROTOCOL.md",
        APPENDIX / "original.sha256",
        s.HERE / "verify.py",
        verify.SUMS,
    ]
    return {p.relative_to(s.ROOT).as_posix(): digest(p) for p in sources}


def public():
    original = APPENDIX / "original.sha256"
    extension = (digest(s.HERE / "resume.py") + "  wka-01-pilot-r/resume.py\n").encode()
    check(
        digest(original) == BEFORE
        and verify.SUMS.read_bytes() == original.read_bytes() + extension,
        "changed initial manifest",
    )
    verify.verify_files()
    verify.verify_launch()


def allocation(group, reasons, used):
    requested = len(group["tasks"]) if reasons else 0
    granted = requested if used + requested <= s.H_LIMIT else 0
    return dict(marked=bool(reasons), requested=requested, assigned=granted)


def old_slot(key, folder, job):
    """Only a known clean dispatch, a pre-dispatch budget refusal or a bare plan."""
    check(read(folder / "planned.json")["request"] == job["sha"], "wrong slot")
    if key in PLANNED:
        check(
            {p.name for p in folder.iterdir()} == {"planned.json"},
            "ambiguous planned slot",
        )
        return None
    r = read(folder / "1/log.json")
    check(
        r["attempt"] == 1
        and r["request_sha"] == job["sha"]
        and read(folder / "1/meter.json")["used_percent"] == r["quota"],
        "meter mismatch",
    )
    if key in BUDGET:
        check(
            r["status"] == "budget"
            and not r["sent"]
            and not r["completed"]
            and r["quota"] == s.THRESHOLD
            and r["usage"] is None
            and "submitted" not in r
            and not (folder / "reservation.json").exists()
            and not (folder / "accepted.json").exists()
            and (folder / "1/answer").read_bytes() == b"",
            "ambiguous budget slot",
        )
        return None
    check(
        r["sent"]
        and r["completed"]
        and r["status"] == "ok"
        and r["usage"]
        and (folder / "locations.json").is_file()
        and (folder / "reservation.json").is_file()
        and (folder / "accepted.json").is_file(),
        "unconfirmed previous dispatch",
    )
    return r


def remaining(plan, done):
    return [
        run.name(g, m, i)
        for g in plan
        for m in g["order"]
        for i in range(len(g["calls"][m]))
        if run.name(g, m, i) not in done
    ]


def checkpoint():
    """Keep the original threshold and paths in force until the first seal passes."""
    public()
    check(
        s.SEAL.is_file() and not run.FAILURE.exists(),
        "missing first seal or unresolved incident",
    )
    verify.local(verify.public_plan())
    seal = read(s.SEAL)
    plan = read(s.PLAN)
    sessions = {read(run.PROBE / "log" / side)["session_sha"] for side in "FI"}
    done, expected = set(), set()
    used = tokens = 0
    for position, g in enumerate(plan[:30], 1):
        modes = dict(g["calls"])
        if position <= 29:
            f = read(FLAGS / f"{g['pair']:02d}.json")
            d = read(FLAGS / f"{g['pair']:02d}-decision.json")
            expected_choice = allocation(g, f["reasons"], used)
            check(
                all(d[k] == v for k, v in expected_choice.items()),
                "earlier assignment mismatch",
            )
            used += d["assigned"]
            if d["assigned"]:
                modes["H"] = modes["A"]
        for m, jobs in modes.items():
            for i, job in enumerate(jobs):
                key = run.name(g, m, i)
                expected.add(key)
                r = old_slot(key, PREVIOUS / key, job)
                if r is not None:
                    check(
                        r["session_sha"] not in sessions and key not in done,
                        "duplicate old send",
                    )
                    sessions.add(r["session_sha"])
                    done.add(key)
                    tokens += r["usage"]["totalTokens"]
    check(
        expected == {p.name for p in PREVIOUS.iterdir()}
        and expected - done == BUDGET | PLANNED
        and {p.parent.name for p in PREVIOUS.glob("*/reservation.json")} == done
        and len(run.logs(PREVIOUS)) == 183
        and Counter(k.split("-")[1] for k in done) == FIRST
        and used == FIRST["H"]
        and not (FLAGS / "30-decision.json").exists()
        and (FLAGS / "30.json").is_file(),
        "first segment coverage",
    )
    elapsed = datetime.fromisoformat(seal["at"]) - datetime.fromisoformat(
        s.frozen()["time"]
    )
    check(
        seal["stopped"]
        and seal["sent"] == len(done) == 181
        and seal["tokens"] == tokens == 1293141
        and elapsed == timedelta(milliseconds=2751119),
        "first segment totals",
    )
    pending = remaining(plan, done)
    check(
        len(pending) == 167 and pending[:4] == ["30-A-3", "30-A-4", "30-A-5", "30-A-6"],
        "incorrect cursor",
    )
    state = dict(
        parent=digest(s.SEAL),
        first=digest(s.FREEZE),
        plan=digest(s.PLAN),
        probe=digest(run.READY),
        completed=sorted(done),
        pending=pending,
        assigned=used,
        active_ms=round(elapsed.total_seconds() * 1000),
        tokens=tokens,
        sources=bindings(),
        weekly_stop=LIMIT,
    )
    return state, plan, sessions


def current(reg):
    check(
        not any((SEG / n).exists() for n in ("STOP", "REVOKED", "failure.json")),
        "segment stopped",
    )
    s.frozen()
    check(
        read(REG) == reg
        and digest(s.SEAL) == reg["parent"]
        and digest(s.FREEZE) == reg["first"]
        and digest(s.PLAN) == reg["plan"]
        and digest(run.READY) == reg["probe"]
        and bindings() == reg["sources"],
        "segment drift",
    )
    # Reuse the four-hour check in run.send, excluding time between the two segments.
    origin = datetime.fromisoformat(reg["time"]) - timedelta(
        milliseconds=reg["active_ms"]
    )
    return {"time": origin.isoformat()}


def register(state):
    rev = (
        subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=s.ROOT)
        .decode()
        .strip()
    )
    for name, value in state["sources"].items():
        check(
            sha(
                subprocess.check_output(["git", "show", rev + ":./" + name], cwd=s.ROOT)
            )
            == value,
            "uncommitted continuation dependency",
        )
    check(
        SEG.is_dir()
        and SEG.resolve() == SEG
        and not any(p.name not in {"stdout.txt", "stderr.txt"} for p in SEG.iterdir()),
        "existing segment",
    )
    reg = dict(state, time=utc(), revision=rev, pid=os.getpid())
    save(REG, reg)
    return reg


def configure(reg, sessions):
    """Configure the pinned dispatcher in this process. Leave the old files untouched."""
    run.LOG = LOG
    run.ROUTES = ROUTES
    run.SEAL = SEAL
    run.wire.VAULT = SEG
    run.wire.quota = run.metered
    run.THRESHOLD = run.wire.WEEK_STOP = LIMIT
    run.frozen = lambda: current(reg)
    run.SENT = len(reg["completed"])
    run.TOKENS = reg["tokens"]
    run.SESSIONS.update(sessions)
    transport = run.wire.one

    def bounded(raw, credit, reserve, n):
        # The two interrupted slots already made one preflight check each.
        previous = int(run.LOCAL.key in BUDGET)
        check(n + previous <= 3, "preflight attempts exhausted")
        log, buf = transport(raw, credit, reserve, n)
        if n + previous == 3 and not log["sent"]:
            run.PAUSED.set()
        return log, buf

    run.wire.one = bounded


def decision(g, used):
    key = f"{g['pair']:02d}"
    route = (FLAGS if g["pair"] == 30 else ROUTES) / (key + ".json")
    if not route.exists():
        check(g["pair"] != 30, "missing sealed selector")
        save(
            route,
            dict(
                at=utc(), reasons=["technical"], flags={}, elapsed_ns=0, response=None
            ),
        )
    if g["pair"] == 30:
        check(
            digest(route) == read(s.SEAL)["routes"][route.name],
            "changed sealed selector",
        )
    choice = allocation(g, read(route)["reasons"], used)
    save(ROUTES / (key + "-decision.json"), dict(at=utc(), **choice))
    return choice["assigned"]


def dispatch():
    state, plan, sessions = checkpoint()
    run.wire.version()
    run.controls()
    reg = register(state)
    configure(reg, sessions)
    used = reg["assigned"]
    seen = set(reg["completed"])

    def issue(job):
        g, m, i = job
        if run.PAUSED.is_set():
            return
        try:
            k = run.name(g, m, i)
            with run.LOCK:
                check(k not in seen and not (LOG / k).exists(), "duplicate dispatch")
                if m != "H":
                    check(k in reg["pending"], "outside remainder")
                seen.add(k)
            run.issue(g, m, i)
        except Exception:
            run.PAUSED.set()
            raise

    with ThreadPoolExecutor(max_workers=2) as pool:
        for rank, g in enumerate(plan[29:], 30):
            if run.PAUSED.is_set():
                break
            print("group", rank, g["series"], g["order"], flush=True)
            for m in g["order"]:
                pending = [
                    (g, m, i)
                    for i in range(len(g["calls"][m]))
                    if run.name(g, m, i) not in reg["completed"]
                ]
                list(pool.map(issue, pending))
                if run.PAUSED.is_set():
                    break
            if run.PAUSED.is_set():
                break
            slots = decision(g, used)
            used += slots
            list(pool.map(issue, [(g, "H", i) for i in range(slots)]))
    current(reg)
    check(
        not run.RESERVED
        and not any(
            (r["sent"] and (not r["completed"] or not r["usage"]))
            or r["status"] in ("isolation", "guard")
            for r in run.logs(LOG)
        ),
        "manual audit required",
    )
    summary = status()
    check(
        summary["calls"] == run.SENT
        and summary["tokens"] == run.TOKENS
        and summary["pending"] == 0
        and summary["H"] <= used <= s.H_LIMIT
        and (
            run.PAUSED.is_set()
            or (summary["A"] + summary["C"] == 317 and summary["H"] == used)
        ),
        "reconciliation failure",
    )
    save(
        SEAL,
        dict(
            at=utc(),
            parent=reg["parent"],
            registration=digest(REG),
            stopped=run.PAUSED.is_set(),
            responses=run.tree(LOG),
            routes=run.tree(ROUTES),
            sent=run.SENT,
            tokens=run.TOKENS,
            assigned=used,
        ),
    )
    print(json.dumps(status()), flush=True)


def status():
    # Read only aggregate technical fields. One reservation may finish during the read.
    completed = {}
    rows = []
    for folder in (PREVIOUS, LOG):
        for p in sorted(folder.glob("*/*/log.json")):
            if not p.stat().st_size:
                continue
            row = read(p)
            rows.append(row)
            if row["sent"]:
                key = p.parent.parent.name
                check(key not in completed, "duplicate delivery")
                completed[key] = row
    totals = Counter(k.split("-")[1] for k in completed)
    confirmed = list(completed.values())
    pending = sum(
        len(list(folder.glob("*/reservation.json"))) for folder in (PREVIOUS, LOG)
    ) - len(confirmed)
    if FAILURE.exists() or run.FAILURE.exists():
        phase = "needs_audit"
    elif SEAL.exists():
        phase = "partial" if read(SEAL)["stopped"] else "sealed"
    elif REG.exists():
        phase = "main"
    else:
        phase = "ready" if s.SEAL.exists() else "prepared"
    probes = run.logs(run.PROBE / "journal")
    return dict(
        stage=phase,
        probe_calls=sum(r["sent"] for r in probes),
        calls=len(confirmed),
        base_plan=317,
        A=totals["A"],
        C=totals["C"],
        H=totals["H"],
        H_limit=s.H_LIMIT,
        valid=sum(r["status"] == "ok" for r in confirmed),
        attempts=len(rows),
        pending=pending,
        tokens=sum(r["usage"]["totalTokens"] for r in confirmed if r["usage"]),
        no_usage=sum(not r["usage"] for r in confirmed),
        weekly_used=max(
            (r["quota"] for r in [*probes, *rows] if "quota" in r), default=None
        ),
        weekly_stop=LIMIT,
        diagnostic_complete=run.DIAG.exists(),
        sealed=SEAL.exists(),
    )


def audit():
    state, plan, sessions = checkpoint()
    if not REG.exists():
        print(
            "Remainder",
            len(state["pending"]),
            "base calls and up to",
            s.H_LIMIT - state["assigned"],
            "H",
        )
        return
    reg = read(REG)
    check(all(reg[k] == v for k, v in state.items()), "registration mismatch")
    current(reg)
    run.THRESHOLD = LIMIT
    used = state["assigned"]
    n = 0
    old = set(state["completed"])
    check(not any((LOG / k).exists() for k in old), "old operation repeated")
    for g in plan[29:]:
        key = f"{g['pair']:02d}"
        route = (FLAGS if g["pair"] == 30 else ROUTES) / (key + ".json")
        decision_file = ROUTES / (key + "-decision.json")
        slots = 0
        if decision_file.exists():
            d = read(decision_file)
            choice = allocation(g, read(route)["reasons"], used)
            check(all(d[k] == v for k, v in choice.items()), "wrong H allocation")
            slots = d["assigned"]
            used += slots
        for m in "ACH":
            for i, job in enumerate(g["calls"]["A" if m == "H" else m]):
                folder = LOG / run.name(g, m, i)
                if not (folder / "locations.json").exists():
                    continue
                check(m != "H" or i < slots, "unassigned H")
                a = read(folder / "accepted.json")
                p = folder / str(a["attempt"])
                r = read(p / "log.json")
                buf = (p / "answer").read_bytes()
                raw = s.request(job)
                reserved = read(folder / "reservation.json")
                check(
                    reserved["request"] == sha(raw)
                    and reserved["attempt"] == a["attempt"]
                    and a["answer"] == sha(buf)
                    and r["sent"]
                    and r["status"] == "ok"
                    and r["session_sha"] not in sessions
                    and r["quota"] < LIMIT
                    and read(p / "meter.json")["used_percent"] == r["quota"],
                    "invalid continuation",
                )
                sessions.add(r["session_sha"])
                run.technical(r, buf, raw, g["credit"] if g["series"] == "I" else "")
                req = s.packet(raw)
                result = run.assess(req, s.parse(buf, req), g["sha"])
                check(
                    result["locations"] == read(folder / "locations.json"),
                    "locator drift",
                )
                if m == "C" and (SEAL.exists() or route.exists()):
                    saved = read(route)
                    check(
                        saved["response"] == sha(buf)
                        and all(saved[k] == result[k] for k in ("reasons", "flags")),
                        "routing drift",
                    )
                n += 1
    summary = status()
    if SEAL.exists():
        seal = read(SEAL)
        check(
            seal["parent"] == state["parent"]
            and seal["registration"] == digest(REG)
            and seal["responses"] == run.tree(LOG)
            and seal["routes"] == run.tree(ROUTES)
            and seal["sent"] == summary["calls"]
            and seal["tokens"] == summary["tokens"]
            and n + len(old) == summary["valid"]
            and used == seal["assigned"]
            and not summary["pending"],
            "bad second seal",
        )
    print("Checked new calls", n, "sealed", SEAL.exists())


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    for flag in ("status", "audit", "run"):
        mode.add_argument("--" + flag, action="store_true")
    args = parser.parse_args()
    if args.status or args.audit:
        sys.addaudithook(verify.offline)
        if args.audit:
            audit()
        else:
            for attempt in range(3):
                try:
                    print(json.dumps(status()))
                    break
                except json.JSONDecodeError:
                    if attempt == 2:
                        raise
                    time.sleep(0.05)
        return
    check(
        not REG.exists() and not SEAL.exists() and not FAILURE.exists(),
        "segment already exists",
    )
    try:
        dispatch()
    except BaseException as exc:
        if (
            REG.exists()
            and read(REG)["pid"] == os.getpid()
            and not SEAL.exists()
            and not FAILURE.exists()
        ):
            save(FAILURE, dict(at=utc(), exception=type(exc).__name__))
        raise


if __name__ == "__main__":
    main()
