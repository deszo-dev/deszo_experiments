"""Final WKA-01D dispatch. Each packet has at most one reservation across all segments."""

from collections import Counter
import sys
import time

import blind
import resume as prior
from guard import (
    HERE,
    EXP,
    VAULT,
    check,
    dump,
    read,
    secure,
    sha,
    save,
    live,
    offline,
    utc,
)

FIRST = 300
ATTEMPT = 305
ROOT = VAULT / "blind-final"
REG = ROOT / "registered.json"
END = ROOT / "end.json"
OLD_CODE = "d63048d6008f44c07792548fc78a9782f218f472fc8ee4f8756178d62a35b4ff"
DELAYS = (5, 15, 45, 90)
TRANSIENT = {
    "account/read: -32603",
    "account/rateLimits/read: -32603",
    "rate unavailable",
}
SEAL = HERE / "finish.sha256"


def code():
    blind.frozen()
    archive = secure(HERE / "resume.sha256").read_bytes()
    check(sha(archive) == OLD_CODE, "previous registration")
    for line in (
        archive.decode("utf8").splitlines() + SEAL.read_text("utf8").splitlines()
    ):
        digest, name = line.split("  ")
        path = HERE / "launch.md" if name == "reports/WKA-01D.md" else EXP / name
        check(
            EXP in path.resolve().parents and sha(secure(path).read_bytes()) == digest,
            "runtime drift",
        )
    return sha(SEAL.read_bytes())


def preflight(event, reserved):
    return (
        not reserved
        and event.get("sent") is False
        and event.get("completed") is False
        and event["status"] == event["failure"] == "transport"
        and event["usage"] is None
        and event["messages"] == event["seconds"] == 0
        and not event["items"]
        and not event["events"]
        and len(event["errors"]) == 1
        and event["errors"][0] in TRANSIENT
        and not {"submitted", "echo", "session_sha"} & event.keys()
        and event["answer_sha"] == sha(b"")
    )


def old_files():
    root = secure(prior.SEGMENT)
    folders = {"reserve", "attempt", "accepted", "logs", "answers", "locks"}
    check(
        {p.name for p in root.iterdir()}
        == folders | {"client-logs", "client-state", "registered.json", "end.json"},
        "unexpected event",
    )
    hashes = {
        name: sha(secure(root / name).read_bytes())
        for name in ("registered.json", "end.json")
    }
    for directory in sorted(folders):
        files = {p.name: p for p in secure(root / directory).iterdir()}
        stop = FIRST if directory in ("accepted", "reserve") else FIRST + 1
        check(
            files.keys() == {blind.call_name(i) for i in range(prior.START, stop)},
            "reservation or attempt gap",
        )
        for name, path in files.items():
            hashes[directory + "/" + name] = sha(secure(path).read_bytes())
    return sha(dump(hashes))


def prefix():
    """Audit fixed technical records, without parsing blind judgments."""
    stamp, items = blind.inventory()
    first = read(secure(blind.REGISTRY))
    second = read(secure(prior.REGISTER))
    end1 = read(secure(blind.RUN / "end.json"))
    end2 = read(secure(prior.END))
    check(
        first["code"] == blind.frozen()
        and first["stamp"] == second["stamp"] == stamp
        and first["quota_stop"] == blind.STOP_AT
        and first["limit"] == blind.MAX_WALL
        and first["window"] == blind.WINDOW
        and first["calls"] == second["calls"] == blind.CALLS
        and first["cli"] == blind.CLI
        and first["model"] == blind.MODEL
        and first["effort"] == "low"
        and end1["reason"] == "budget"
        and end2["reason"] == "transport"
        and second["first"] == prior.START
        and second["code"] == OLD_CODE
        and second["quota_stop"] == prior.STOP_AT
        and prior.interval_ms(first["created"], end1["ended"])
        == second["prior_ms"]
        == prior.PREFIX_MS
        and second["remaining_ms"] == prior.REMAINING_MS,
        "previous limits",
    )
    one = prior.history()
    two = old_files()
    check(one == second["previous"], "original changed")
    marker, _ = read(blind.RUN / "canary.json")
    sessions = set()
    logs = []
    for i in range(-2, blind.CALLS):
        raw, credit = (
            (blind.synthetic(marker, i == -1), "")
            if i < 0
            else blind.get_packet(i, items[i])
        )
        if i == prior.START:
            old, _ = prior.bound_event(blind.RUN, i, raw, credit)
            prior.unsent(old)
            logs.append((1, i, old, None))
        if i < FIRST:
            stage = 1 if i < prior.START else 2
            root = blind.RUN if stage == 1 else prior.SEGMENT
            limit = blind.STOP_AT if stage == 1 else prior.STOP_AT
            event = prior.accepted(root, i, raw, credit, sessions, limit)
            if stage == 2:
                check(
                    0
                    <= prior.interval_ms(second["created"], event["submitted"])
                    < prior.REMAINING_MS,
                    "late send",
                )
            logs.append((stage, i, event, root / "answers" / blind.call_name(i)))
        elif i == FIRST:
            event, _ = prior.bound_event(prior.SEGMENT, i, raw, credit)
            check(
                event["attempt"] == ATTEMPT - 1
                and preflight(event, False)
                and event["errors"] == ["account/read: -32603"],
                "unconfirmed delivery",
            )
            logs.append((2, i, event, None))
    check(
        len(sessions) == FIRST + 2
        and [e["attempt"] for _, _, e, _ in logs] == list(range(1, ATTEMPT))
        and sum((e["usage"] or {}).get("totalTokens", 0) for _, _, e, _ in logs)
        == 2073291,
        "prior accounting",
    )
    reg = dict(
        code=code(),
        stamp=stamp,
        previous=[one, two],
        first=FIRST,
        calls=blind.CALLS,
        quota_stop=prior.STOP_AT,
        active_ms=prior.PREFIX_MS + prior.interval_ms(second["created"], end2["ended"]),
    )
    return reg, items, sessions, logs


def binding(event, raw, credit, answer):
    prompt = (HERE / "prompt.txt").read_text("utf8")
    if credit:
        prompt += "\nАтрибуция материала, только для сведения. " + credit
    check(
        event["request_sha"] == sha(raw)
        and event["prompt_sha"] == sha(prompt.encode())
        and event["answer_sha"] == sha(answer)
        and event["schema_sha"] == sha(dump(blind.SCHEMA))
        and event["cli"] == blind.CLI
        and event["model"] == blind.MODEL
        and event["effort"] == "low",
        "changed input",
    )


def attempts():
    return sorted((ROOT / "journal").glob("*.json"))


def audit():
    reg, items, sessions, logs = prefix()
    if not REG.exists():
        return items, logs
    saved = read(secure(REG))
    check(saved == dict(reg, created=saved["created"]), "continuation changed")
    idx = FIRST
    retries = 0
    reservations = set()
    receipts = set()
    for seq, path in enumerate(attempts(), ATTEMPT):
        record = read(secure(path))
        event = record["event"]
        check(
            idx < blind.CALLS
            and record["index"] == idx
            and path.stem == f"{seq:05}"
            and event["attempt"] == seq,
            "order drift",
        )
        name = blind.call_name(idx)
        check(read(secure(ROOT / "attempt" / path.name))["index"] == idx, "attempt")
        proof = secure(ROOT / "locks" / path.name)
        check(read(proof)["log"] == sha(path.read_bytes()), "journal seal")
        answer = secure(ROOT / "answers" / path.name)
        raw, credit = blind.get_packet(idx, items[idx])
        binding(event, raw, credit, answer.read_bytes())
        logs.append((3, idx, event, answer if event["sent"] else None))
        if event["sent"]:
            check(idx not in reservations, "duplicate submission")
            reserve = read(secure(ROOT / "reserve" / name))
            check(
                reserve["attempt"] == seq and reserve["raw"] == sha(raw),
                "reserve drift",
            )
            reservations.add(idx)
        if event["status"] == "ok":
            receipt = read(secure(ROOT / "accepted" / name))
            check(
                receipt["attempt"] == seq
                and receipt["lock"] == sha(proof.read_bytes()),
                "receipt",
            )
            prior.validate_accepted(event, prior.STOP_AT, sessions)
            receipts.add(idx)
            retries = 0
            idx += 1
        elif preflight(event, False) and retries < len(DELAYS):
            retries += 1
        else:
            check(path == attempts()[-1], "continued after unsafe attempt")
    if END.is_file():
        end = read(secure(END))
        check(
            {p.name for p in (ROOT / "reserve").glob("*.json")}
            == {blind.call_name(i) for i in reservations}
            and {p.name for p in (ROOT / "accepted").glob("*.json")}
            == {blind.call_name(i) for i in receipts},
            "extra submission",
        )
        check(
            end["digest"] == digest()
            and (end["reason"] != "complete" or idx == blind.CALLS),
            "final seal",
        )
    return items, logs


def digest():
    files = {}
    for folder in ("attempt", "reserve", "journal", "answers", "locks", "accepted"):
        for p in sorted((ROOT / folder).glob("*.json")):
            files[f"{folder}/{p.name}"] = sha(secure(p).read_bytes())
    return sha(dump(files))


def stop(reason):
    save(END, dict(reason=reason, ended=utc(), digest=digest()))


def status():
    state = prior.status()
    if not REG.exists():
        return state
    reg = read(REG)
    state.update(
        status="running",
        continued=reg["created"],
        ended=None,
        pending=0,
        attempts=ATTEMPT - 1,
        remaining_seconds=None,
    )
    state.pop("reason", None)
    state.pop("last", None)
    for path in attempts():
        if not (ROOT / "locks" / path.name).exists():
            break
        event = read(path)["event"]
        state["attempts"] += 1
        if event["sent"]:
            state["dev_sent"] += 1
            state["missing_usage"] += int(not event["usage"])
            state["tokens"] += (event["usage"] or {}).get("totalTokens", 0)
        state["last"] = event["status"]
        state["quota_last"] = event.get("quota")
    state["pending"] = len(list((ROOT / "reserve").glob("*.json"))) - (
        state["dev_sent"] - FIRST
    )
    state["dev_ok"] = FIRST + len(list((ROOT / "accepted").glob("*.json")))
    state["pairs"] = state["dev_ok"] // 2
    if END.is_file():
        end = read(END)
        state.update(
            reason=end["reason"],
            ended=end["ended"],
            status="complete" if end["reason"] == "complete" else "stopped",
        )
    state["active_seconds"] = (
        reg["active_ms"] + prior.interval_ms(reg["created"], state["ended"] or utc())
    ) / 1000
    return state


def execute():
    check(not ROOT.exists(), "already started")
    reg, items, sessions, _ = prefix()
    marker, private = read(blind.RUN / "canary.json")
    ROOT.mkdir()
    reg["created"] = utc()
    save(REG, reg)
    serial = ATTEMPT
    try:
        transport = blind.adapter()
        transport.WEEK_STOP = prior.STOP_AT
        transport.VAULT = ROOT
        old_quota = transport.quota

        def quota(rpc):
            try:
                return prior.quota_percent(old_quota(rpc))
            except (KeyError, TypeError, ValueError) as exc:
                raise RuntimeError("rate unavailable") from exc

        transport.quota = quota

        def guard():
            live()
            check(
                code() == reg["code"]
                and blind.inventory()[0] == reg["stamp"]
                and read(secure(REG)) == reg
                and not END.exists(),
                "authorization changed",
            )

        for idx in range(FIRST, blind.CALLS):
            name = blind.call_name(idx)
            raw, credit = blind.get_packet(idx, items[idx])

            def reserve():
                guard()
                check(
                    blind.get_packet(idx, items[idx]) == (raw, credit), "packet changed"
                )
                check(
                    not any(
                        (root / folder / name).exists()
                        for root in (blind.RUN, prior.SEGMENT, ROOT)
                        for folder in ("reserve", "accepted")
                    ),
                    "already reserved",
                )
                save(
                    ROOT / "reserve" / name,
                    dict(at=utc(), attempt=serial, raw=sha(raw)),
                )

            for retry in range(len(DELAYS) + 1):
                guard()
                key = f"{serial:05}.json"
                save(ROOT / "attempt" / key, dict(index=idx, at=utc()))
                event, answer = transport.one(raw, credit, reserve, serial)
                save(ROOT / "answers" / key, answer)
                record = dict(index=idx, event=event)
                save(ROOT / "journal" / key, record)
                lock = dict(at=utc(), log=sha(dump(record) + b"\n"))
                save(ROOT / "locks" / key, lock)
                binding(event, raw, credit, answer)
                reserved = (ROOT / "reserve" / name).exists()
                if event["status"] != "ok":
                    if retry < len(DELAYS) and preflight(event, reserved):
                        serial += 1
                        time.sleep(DELAYS[retry])
                        continue
                    return stop(event["status"])
                prior.validate_accepted(event, prior.STOP_AT, sessions)
                check(
                    reserved
                    and private.encode() not in answer
                    and marker.encode() not in answer,
                    "isolation",
                )
                save(
                    ROOT / "accepted" / name,
                    dict(attempt=serial, at=utc(), lock=sha(dump(lock) + b"\n")),
                )
                serial += 1
                break
        stop("complete")
    except Exception:
        if not END.exists():
            stop("guard")
        raise


if __name__ == "__main__":
    check(
        sys.argv[1:] in (["--run"], ["--status"], ["--check"]),
        "usage: finish.py --run|--check|--status",
    )
    if sys.argv[1] == "--run":
        execute()
    else:
        sys.addaudithook(offline)
    if sys.argv[1] == "--check":
        _, records = audit()
        counts = Counter(event["status"] for _, _, event, _ in records)
        print(
            dump(
                dict(
                    accepted=counts["ok"] - 2,
                    probes=2,
                    attempts=len(records),
                    sent=sum(int(event["sent"]) for _, _, event, _ in records),
                    quota_stop=prior.STOP_AT,
                )
            ).decode()
        )
    else:
        print(dump(status()).decode())
