"""One S2 snapshot per case; fresh, tool-free S2 calls for both selectors."""

import argparse
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

from core import (
    CASES,
    CFG,
    LOCAL,
    ROOT,
    SCHEMA,
    A,
    K,
    check_freeze,
    dump,
    features,
    jobs,
    js,
    jsonl,
    now,
    payload,
    projection,
    query,
    read,
    require,
    rows,
    search_state,
    sha,
    validate,
    write,
)

sys.path.insert(0, str(A))
from collect import (
    Log,
    Monitor,
    Stop,
    agent_env,
    client,
    error_kind,
    guard,
    settings,
    token_count,
    windows,
)

sys.path.pop(0)
STATE = LOCAL / "records"
SNAPS = LOCAL / "snapshots"
STOP = LOCAL / "STOP"
SFILE = ROOT / "snapshots.jsonl"
PICKS = ROOT / "choices.jsonl"


def pinned(name):
    rev = subprocess.check_output(
        ["git", "log", "-1", "--format=%H", "--", name], cwd=ROOT, text=True
    ).strip()
    path = (ROOT / name).relative_to(ROOT.parents[2]).as_posix()
    require(
        rev
        and subprocess.check_output(["git", "show", rev + ":" + path], cwd=ROOT)
        == (ROOT / name).read_bytes(),
        "not committed " + name,
    )
    return rev


def config(search):
    cfg = settings("A1" if search else "D3")
    require(cfg["model"] == CFG["model"] and cfg["model_reasoning_effort"] == CFG["effort"], "model")
    return cfg


def quota():
    cfg = config(False)
    with tempfile.TemporaryDirectory(prefix="wda-b-quota-") as work:
        with client.process(["app-server", "--stdio", *client.flags(cfg)], work) as p:
            rpc = client.RPC(p, True)
            guard(rpc, work, cfg)
            rl = rpc.call("account/rateLimits/read", {})["rateLimits"]
            require(not (rl.get("credits") or {}).get("hasCredits"), "credits")
            return dict(time=now(), plan=rl.get("planType"), windows=windows(rl))


def execute(text, search):
    log = Log()
    events = {}
    monitor = Monitor(CFG["process_s"], STOP)
    cfg = config(search)
    record = dict(
        start=now(),
        web=cfg["web_search"],
        request_bytes=len(text.encode()),
        model=CFG["model"],
        effort=CFG["effort"],
        price=None,
        network_bytes=None,
        reason="not_metered",
    )
    status = "no_result"

    def receive(msg):
        monitor.io += len(dump(msg).encode())
        if monitor.io > CFG["event_bytes"]:
            raise Stop("output_limit")
        if msg.get("method") in ("item/started", "item/completed"):
            item = msg["params"]["item"]
            if item.get("type") == "webSearch":
                if not search:
                    raise Stop("unexpected_tool")
                if msg["method"] == "item/completed":
                    a = item.get("action") or {}
                    raw = item.get("results")
                    qs = a.get("queries") or [a.get("query") or item.get("query")]
                    events[item["id"]] = dict(
                        type=a.get("type"),
                        queries=qs,
                        results=raw,
                        error=bool(
                            item.get("error")
                            or any(
                                isinstance(r, dict) and (r.get("title") == "Internal Error" or r.get("error"))
                                for r in (raw or [])
                            )
                        ),
                    )
        log.event(msg)
        if len(log.calls) > 1:
            raise Stop("multiple_actions")

    try:
        require(len(text.encode()) <= CFG["max_prompt_bytes"], "prompt budget")
        with tempfile.TemporaryDirectory(prefix="wda-b-") as work:
            with monitor.run(
                [client.BIN, "app-server", "--stdio", *client.flags(cfg)], work, agent_env()
            ) as proc:
                rpc = client.RPC(proc, experimental=True)
                rpc.event = receive
                guard(rpc, work, cfg)
                thread = rpc.call(
                    "thread/start",
                    dict(
                        model=CFG["model"],
                        modelProvider="openai",
                        cwd=work,
                        ephemeral=True,
                        approvalPolicy="never",
                        sandbox="read-only",
                    ),
                )
                if (
                    thread["sandbox"]["type"] != "readOnly"
                    or thread["approvalPolicy"] != "never"
                    or thread["model"] != CFG["model"]
                    or thread["modelProvider"] != "openai"
                ):
                    raise Stop("isolation")
                tid = thread["thread"]["id"]
                state = guard(rpc, work, cfg, tid)
                record.update(guarded=True, auth=state["auth"], tools=state["tools"], requested=now())
                request = dict(
                    threadId=tid,
                    model=CFG["model"],
                    effort=CFG["effort"],
                    input=[dict(type="text", text=text)],
                )
                if not search:
                    request["outputSchema"] = SCHEMA
                rpc.call("turn/start", request)
                while not log.terminal:
                    rpc.receive()
                status = "ok" if log.ok else "turn_error"
    except Stop as exc:
        status = str(exc)
    except Exception as exc:
        status = type(exc).__name__
        log.errors.append(error_kind(str(exc)))
    record.update(
        end=now(),
        elapsed=round(time.monotonic() - monitor.began, 5),
        cpu_s=round(monitor.cpu, 4),
        peak_rss=monitor.rss,
        stream_bytes=monitor.io,
        tokens=token_count(log.usage),
        usage=log.usage,
        status=monitor.stop or status,
        errors=log.errors,
        actions=len(log.calls),
        answer_sha=sha(log.answer),
    )
    return record, list(events.values()), log.answer


def public_snapshot(c, record, events):
    status = search_state(record["status"], events, CASES[c]["query"])
    e = events[0] if len(events) == 1 else {}
    raw = e.get("results") or []
    keep = projection(CASES[c], raw) if status == "ok" else []
    private = dict(
        case_id=c,
        observed=record.get("end"),
        operation_id="search-" + c,
        items=keep,
        queries=[e["queries"] for e in events],
        status=status,
    )
    sid = "snap-" + sha(private)[:24]
    path = SNAPS / (c + ".json")
    write(path, private, exclusive=True)
    public = []
    for f, x in zip(features(CASES[c], keep), keep):
        f.update({k: x[k] for k in ("fields", "title_cut", "snippet_cut", "title_raw", "snippet_raw")})
        f["original_sha"] = x["url_hash"]
        public.append(f)
    return dict(
        case_id=c,
        snapshot_id=sid,
        operation_id=private["operation_id"],
        search=record,
        status=status,
        queries=[q if q == [CASES[c]["query"]] else dict(sha=sha(q)) for q in private["queries"]],
        input_sha=sha(query(c)),
        snapshot_sha=sha(private),
        raw_count=len(raw),
        retained=len(keep),
        truncated=len(raw) > len(keep),
        local_bytes=path.stat().st_size,
        items=public,
    )


def process_search(c):
    info, ev, _ = execute(query(c), True)
    return public_snapshot(c, info, ev)


def skip(reason):
    return dict(
        status=reason,
        elapsed=0,
        cpu_s=0,
        peak_rss=None,
        stream_bytes=0,
        tokens=0,
        start=now(),
        end=now(),
        actions=0,
        errors=[],
        price=None,
    )


def choose(task, snapshot, forced=None):
    job, depth, c, u, rep = task
    case = CASES[c]
    snap = js(SNAPS / (c + ".json"))
    require(sha(snap) == snapshot["snapshot_sha"], "altered search")
    t = time.perf_counter()
    t0 = time.thread_time()
    text, view = payload(case, snap["items"], depth, u)
    ids = [x["id"] for x in view]
    is_model = u in ("U5", "U6")
    record = skip("local")
    prep = time.perf_counter() - t
    prep_cpu = time.thread_time() - t0
    picked = []
    if snapshot["status"] != "ok":
        state = "no_snapshot_" + snapshot["status"]
    elif not ids:
        state = "empty_pool"
    elif not is_model:
        picked = ids[:K]
        state = "chosen"
    elif forced:
        state = forced
    elif len(text.encode()) > CFG["max_prompt_bytes"]:
        state = "prompt_limit"
    else:
        record, events, answer = execute(text, False)
        if record["status"] == "ok" and not events:
            state, picked = validate(answer, ids)
        else:
            state = record["status"]
    choices = [
        {k: x[k] for k in ("id", "pos", "unique", "permitted")}
        for cid in picked
        for x in view
        if x["id"] == cid
    ]
    return dict(
        operation_id=job,
        snapshot_id=snapshot["snapshot_id"],
        case_id=c,
        strategy=u,
        depth=depth,
        repeat=rep,
        input_sha=sha(text),
        schema_sha=sha(SCHEMA) if is_model else None,
        pool=ids,
        outcome=state,
        picks=choices,
        prep_s=round(prep, 7),
        prep_cpu_s=round(prep_cpu, 7),
        cost=record,
    )


def batch(items, fn, phase):
    stats = js(LOCAL / "before.json")
    started = stats["clock"]
    opdir = STATE / phase
    opdir.mkdir(parents=True, exist_ok=True)
    observed = {}
    stopped = None
    tasks = list(items)
    for idx in range(0, len(tasks), CFG["parallel"]):
        chunk = tasks[idx : idx + CFG["parallel"]]
        todo = []
        for entry in chunk:
            key = entry if phase == "search" else entry[0]
            p = opdir / (key + ".json")
            if p.exists():
                observed[key] = js(p)
            else:
                todo.append((key, p, entry))
        if not todo:
            continue
        require(
            subprocess.check_output([client.BIN, "--version"], text=True).strip().split()[-1] == CFG["exe"],
            "version",
        )
        records = [js(p) for p in sorted(STATE.glob("*/*.json"))]
        costs = [x.get("cost", x.get("search")) for x in records]
        if sum(x["tokens"] if x["tokens"] is not None else 32000 for x in costs) >= CFG["tokens"]:
            stopped = "tokens"
        if time.time() - started > CFG["wall_s"]:
            stopped = "time"
        if STOP.exists():
            stopped = "cancelled"
        if sum(p.stat().st_size for p in LOCAL.rglob("*") if p.is_file()) > CFG["max_local_bytes"]:
            stopped = "space"
        if any(
            x["status"] in ("unexpected_tool", "isolation", "account", "rerouted", "configuration")
            or set(x["errors"]) & {"quota", "rate limit", "usage_limit", "credits", "unauthorized"}
            for x in costs
        ):
            stopped = "provider_stop"
        launched = [
            x.get("cost", x.get("search"))
            for x in observed.values()
            if x.get("cost", x.get("search")).get("requested")
        ]
        if len(launched) >= 3 and all(v["status"] != "ok" for v in launched[-3:]):
            stopped = "failures"

        def run(t):
            key, p, entry = t
            write(p.with_suffix(".started"), now(), exclusive=True)
            if phase == "search" and stopped:
                val = public_snapshot(entry, skip(stopped), [])
            elif phase == "rank":
                val = fn(entry, stopped)
            else:
                val = fn(entry)
            write(p, val, exclusive=True)
            return val

        with ThreadPoolExecutor(max_workers=CFG["parallel"]) as ex:
            for (key, p, entry), result in zip(todo, ex.map(run, todo)):
                observed[key] = result
                cost = result.get("cost", result.get("search"))
                print(
                    key,
                    result.get("status", result.get("outcome")),
                    cost["tokens"],
                    cost["elapsed"],
                    flush=True,
                )
    return [observed[x if phase == "search" else x[0]] for x in tasks]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("stage", choices=("search", "rank"))
    opt = parser.parse_args()
    check_freeze()
    pinned("inputs.json")
    b = LOCAL / "before.json"
    if opt.stage == "search":
        from history import reconstruct

        require(rows(ROOT / "history.jsonl") == reconstruct(), "H")
        if not b.exists():
            q = quota()
            require(
                q["plan"] == "prolite" and max(t["usedPercent"] for t in q["windows"].values()) < 75, "quota"
            )
            write(b, dict(clock=time.time(), account=q), exclusive=True)
        results = batch(CASES, process_search, "search")
        write(SFILE, jsonl(results), exclusive=True)
    else:
        pinned("snapshots.jsonl")
        snapshots = {r["case_id"]: r for r in rows(SFILE)}
        require(list(snapshots) == list(CASES), "missing tasks")
        results = batch(jobs(), lambda j, stop: choose(j, snapshots[j[2]], stop), "rank")
        write(PICKS, jsonl(results), exclusive=True)
        write(
            ROOT / "usage.json",
            dict(
                before=js(b)["account"],
                after=quota(),
                audit_sha=sha(read(SFILE)),
                manifest_sha=sha(read(PICKS)),
            ),
            exclusive=True,
        )
        write(ROOT / "choices.sha256", sha(read(PICKS)) + "  choices.jsonl\n", exclusive=True)


if __name__ == "__main__":
    main()
