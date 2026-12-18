"""Append-only WKA-01D continuation. Technical audit only, never decode dev answers."""

from datetime import datetime
import sys
import time

import blind
from guard import (
    HERE,
    EXP,
    VAULT,
    check,
    dump,
    load,
    read,
    secure,
    sha,
    save,
    live,
    offline,
    utc,
)

START = 116
STOP_AT = 90
SEGMENT = VAULT / "blind-90"
REGISTER = SEGMENT / "registered.json"
END = SEGMENT / "end.json"
BASE_DIGEST = "18379b3672a22ce08f99c61a17bbdbe04358568116f2c9f6e40f17ab6dfd8097"
PREFIX_MS = 2803277
REMAINING_MS = blind.MAX_WALL * 1000 - PREFIX_MS


def interval_ms(start, end):
    delta = datetime.fromisoformat(end) - datetime.fromisoformat(start)
    return delta // datetime.resolution // 1000


def runtime():
    """The original release and the registered continuation are both immutable."""
    blind.frozen()
    old = (HERE / "original.sha256").read_bytes()
    check(sha(old) == BASE_DIGEST, "original release")
    manifest = (EXP / "reports/WKA-01D.sha256").read_bytes()
    check(set(old.splitlines()) <= set(manifest.splitlines()), "missing old files")
    checked = set()
    for line in manifest.decode("ascii").splitlines():
        expected, name = line.split("  ")
        path = secure(EXP / name)
        check(
            EXP in path.parents
            and name not in checked
            and sha(path.read_bytes()) == expected,
            "code drift",
        )
        checked.add(name)
    check(
        {"wka-01d/resume.py", "wka-01d/RESUME.md", "wka-01d/original.sha256"}
        <= checked,
        "registration files",
    )
    return sha(manifest)


def quota_percent(value):
    check(type(value) in (int, float) and 0 <= value <= 100, "missing quota")
    return value


def unsent(log):
    """The only eligible restart is the original no-send budget event."""
    check(
        log["sent"] is False
        and log["completed"] is False
        and log["status"] == log["failure"] == "budget"
        and log["attempt"] == START + 3
        and log["quota"] == blind.STOP_AT
        and log["usage"] is None
        and log["messages"] == log["seconds"] == 0
        and not log["items"]
        and not log["events"]
        and not log["errors"]
        and not {"submitted", "echo", "session_sha"} & log.keys()
        and log["answer_sha"] == sha(b""),
        "uncertain prior submission",
    )


def validate_accepted(log, limit, sessions):
    cfg = log["config"]
    check(
        log["status"] == "ok"
        and log["failure"] is None
        and not log["errors"]
        and log["sent"] is True
        and log["completed"] is True
        and log["request_sha"] == log["echo"]
        and log["events"]["turn/started"]
        == log["events"]["turn/completed"]
        == log["messages"]
        == 1
        and log["session_sha"] not in sessions
        and quota_percent(log["quota"]) < limit,
        "session audit",
    )
    check(
        cfg["auth"] == "chatgpt"
        and cfg["mode"] == "disabled"
        and cfg["provider"] == "openai"
        and not any(
            cfg[k]
            for k in "tools network local_host standalone enabled unlisted environment configured_mcp unexpected_mcp".split()
        )
        and all(
            t in ("userMessage", "reasoning", "agentMessage") for _, t in log["items"]
        ),
        "client isolation",
    )
    usage = log["usage"]
    check(
        0
        < usage["totalTokens"]
        == usage["inputTokens"] + usage["outputTokens"]
        < log["window"]
        and 0 <= usage["cachedInputTokens"] <= usage["inputTokens"],
        "usage",
    )
    sessions.add(log["session_sha"])


def bound_event(root, i, raw, credit):
    name = blind.call_name(i)
    log = secure(root / "logs" / name).read_bytes()
    answer = secure(root / "answers" / name).read_bytes()
    proof = secure(root / "locks" / name).read_bytes()
    event, seal = load(log), load(proof)
    prompt = (HERE / "prompt.txt").read_text("utf8")
    if credit:
        prompt += "\nАтрибуция материала, только для сведения. " + credit
    check(
        sha(log) == seal["log"]
        and sha(answer) == seal["answer"] == event["answer_sha"]
        and event["request_sha"] == sha(raw)
        and event["schema_sha"] == sha(dump(blind.SCHEMA))
        and event["prompt_sha"] == sha(prompt.encode())
        and event["model"] == blind.MODEL
        and event["cli"] == blind.CLI
        and event["effort"] == "low"
        and event["attempt"] == i + (3 if root == blind.RUN else 4),
        "record binding",
    )
    return event, sha(proof)


def accepted(root, i, raw, credit, sessions, limit):
    name = blind.call_name(i)
    event, lock = bound_event(root, i, raw, credit)
    check(
        read(secure(root / "reserve" / name))["raw"] == sha(raw)
        and read(secure(root / "accepted" / name))["lock"] == lock,
        "reservation or receipt",
    )
    validate_accepted(event, limit, sessions)
    return event


def expected_index():
    names = {"canary.json", "end.json", "registered.json"}
    for directory in ("attempt", "logs", "answers", "locks", "reserve", "accepted"):
        n = START if directory in ("reserve", "accepted") else START + 1
        names.update(f"{directory}/{blind.call_name(i)}" for i in range(-2, n))
    return names


def history():
    """An extra attempt, answer or reserve, even outside the known prefix, blocks resumption."""
    root = secure(blind.RUN)
    files = {
        p.relative_to(root).as_posix(): p
        for p in root.rglob("*")
        if secure(p).is_file()
    }
    check(files.keys() == expected_index(), "unexplained or missing prior event")
    return sha(dump({k: sha(p.read_bytes()) for k, p in files.items()}))


def prefix():
    code = runtime()
    stamp, items = blind.inventory()
    prior = read(secure(blind.REGISTRY))
    end = read(secure(blind.RUN / "end.json"))
    check(
        prior["code"] == blind.frozen()
        and prior["stamp"] == stamp
        and prior["quota_stop"] == blind.STOP_AT
        and prior["limit"] == blind.MAX_WALL
        and prior["window"] == blind.WINDOW
        and prior["calls"] == blind.CALLS
        and prior["cli"] == blind.CLI
        and prior["model"] == blind.MODEL
        and prior["effort"] == "low"
        and end["reason"] == "budget"
        and interval_ms(prior["created"], end["ended"]) == PREFIX_MS,
        "wrong stop or time",
    )
    digest = history()
    marker, _ = read(blind.RUN / "canary.json")
    sessions = set()
    tokens = 0
    for i in range(-2, blind.CALLS):
        raw, credit = (
            (blind.synthetic(marker, i == -1), "")
            if i < 0
            else blind.get_packet(i, items[i])
        )
        if i < START:
            event = accepted(blind.RUN, i, raw, credit, sessions, blind.STOP_AT)
            tokens += event["usage"]["totalTokens"]
        elif i == START:
            log, _ = bound_event(blind.RUN, i, raw, credit)
            unsent(log)
    check(
        tokens == 927040 and len(sessions) == START + 2 and digest == history(),
        "prefix drift",
    )
    return (
        dict(
            previous=digest,
            stamp=stamp,
            code=code,
            first=START,
            calls=blind.CALLS,
            quota_stop=STOP_AT,
            prior_ms=PREFIX_MS,
            remaining_ms=REMAINING_MS,
        ),
        items,
        sessions,
    )


def status():
    state = blind.status()
    state["quota_stop"] = STOP_AT
    if not REGISTER.exists():
        return state
    reg = read(REGISTER)
    state.update(status="running", resumed=reg["created"], ended=None, pending=0)
    state.pop("reason", None)
    state.pop("last", None)
    for i in range(START, blind.CALLS):
        name = blind.call_name(i)
        log = SEGMENT / "logs" / name
        if not log.is_file():
            state["pending"] = int((SEGMENT / "reserve" / name).is_file())
            break
        row = read(log)
        if row["sent"]:
            state["dev_sent"] += 1
            state["missing_usage"] += int(not row["usage"])
            state["tokens"] += (row.get("usage") or {}).get("totalTokens", 0)
        state["last"] = row["status"]
        state["quota_last"] = row.get("quota")
        if (SEGMENT / "accepted" / name).is_file():
            state["dev_ok"] += 1
    state["pairs"] = state["dev_ok"] // 2
    if END.is_file():
        end = read(END)
        state.update(
            status="complete" if end["reason"] == "complete" else "stopped",
            ended=end["ended"],
            reason=end["reason"],
        )
    elapsed = interval_ms(reg["created"], state["ended"] or utc())
    state["active_seconds"] = (PREFIX_MS + elapsed) / 1000
    state["remaining_seconds"] = max(0, REMAINING_MS - elapsed) / 1000
    if state["status"] == "running" and elapsed > REMAINING_MS + 260000:
        state["status"] = "incomplete"
    return state


def audit():
    registration, items, sessions = prefix()
    if REGISTER.exists():
        reg = read(secure(REGISTER))
        check(reg == dict(registration, created=reg["created"]), "changed continuation")
        complete = {p.name for p in (SEGMENT / "accepted").glob("*.json")}
        stop = START + len(complete)
        check(
            stop <= blind.CALLS
            and complete == {blind.call_name(i) for i in range(START, stop)},
            "gap",
        )
        for i in range(START, stop):
            raw, credit = blind.get_packet(i, items[i])
            event = accepted(SEGMENT, i, raw, credit, sessions, STOP_AT)
            check(
                0 <= interval_ms(reg["created"], event["submitted"]) < REMAINING_MS,
                "late send",
            )
        if END.exists() and read(END)["reason"] == "complete":
            check(stop == blind.CALLS, "incomplete run")
    return dict(
        prefix=START,
        accepted=len(sessions) - 2,
        probes=2,
        quota_stop=STOP_AT,
        original_ms=PREFIX_MS,
        allowance_ms=REMAINING_MS,
    )


def finish(reason):
    save(END, dict(ended=utc(), reason=reason))


def execute():
    check(not SEGMENT.exists(), "continuation exists, no automatic retry")
    registration, items, sessions = prefix()
    marker, private = read(blind.RUN / "canary.json")
    SEGMENT.mkdir()  # exclusive start, even across concurrent invocations
    started = time.monotonic()
    deadline = started + REMAINING_MS / 1000
    reg = dict(registration, created=utc())
    save(REGISTER, reg)
    try:
        transport = blind.adapter()
        transport.WEEK_STOP = STOP_AT
        transport.VAULT = SEGMENT
        original_quota = transport.quota
        transport.quota = lambda rpc: quota_percent(original_quota(rpc))

        def unchanged():
            live()
            check(
                runtime() == reg["code"]
                and blind.inventory()[0] == reg["stamp"]
                and read(secure(REGISTER)) == reg
                and not END.exists(),
                "changed registration",
            )

        for i in range(START, blind.CALLS):
            if time.monotonic() >= deadline:
                return finish("time")
            unchanged()
            name = blind.call_name(i)
            raw, credit = blind.get_packet(i, items[i])

            def reserve():
                unchanged()
                check(blind.get_packet(i, items[i]) == (raw, credit), "packet changed")
                check(
                    not (blind.RUN / "reserve" / name).exists()
                    and not (blind.RUN / "accepted" / name).exists(),
                    "already reserved",
                )
                if time.monotonic() >= deadline:
                    raise transport.BudgetStop()
                save(SEGMENT / "reserve" / name, dict(raw=sha(raw), at=utc()))

            save(SEGMENT / "attempt" / name, dict(at=utc()))
            event, answer = transport.one(raw, credit, reserve, i + 4)
            save(SEGMENT / "answers" / name, answer)
            save(SEGMENT / "logs" / name, event)
            save(
                SEGMENT / "locks" / name,
                dict(at=utc(), log=sha(dump(event) + b"\n"), answer=sha(answer)),
            )
            stored, lock = bound_event(SEGMENT, i, raw, credit)
            check(stored == event, "journal drift")
            if event["status"] != "ok":
                reason = event["status"]
                if reason == "budget" and time.monotonic() >= deadline:
                    reason = "time"
                return finish(reason)
            validate_accepted(event, STOP_AT, sessions)
            check(
                marker.encode() not in answer
                and private.encode() not in answer
                and read(secure(SEGMENT / "reserve" / name))["raw"] == sha(raw),
                "isolation",
            )
            save(SEGMENT / "accepted" / name, dict(at=utc(), lock=lock))
        finish("complete")
    except Exception:
        if not END.exists():
            finish("guard")
        raise


if __name__ == "__main__":
    check(
        sys.argv[1:] in (["--status"], ["--check"], ["--run"]),
        "usage: resume.py --status|--check|--run",
    )
    if sys.argv[1] == "--run":
        execute()
    else:
        sys.addaudithook(offline)
    print(dump(audit() if sys.argv[1] == "--check" else status()).decode())
