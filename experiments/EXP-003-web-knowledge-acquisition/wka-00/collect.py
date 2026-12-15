"""One row per process. No network operation on import or in offline checks."""
from collections import Counter
from pathlib import Path
from time import monotonic
from urllib.parse import urlsplit
import argparse
import json
import re
import subprocess
import tempfile

from client import BIN, MODEL, EFFORT, SITES, config, environment, flags, inspect, process, RPC
from common import LOCAL, ROOT, inputs, now, prompt, read, save, sha

EXTRA = read(ROOT / "search-pair.json")
MATRIX = {r["id"]: r for r in read(ROOT / "matrix.json")}
PAIR = {r["id"]: r for r in EXTRA["rows"]}


def task_text(job):
    text = prompt(job["task"])
    return text + "\n" + EXTRA["instruction"] if job["id"] in PAIR else text


def ensure(ok, why):
    if not ok:
        raise RuntimeError(why)


def guard(rpc, cwd, job, info, tid=None):
    v = inspect(rpc, cwd, tid)
    info["thread_config" if tid else "config"] = v
    ensure(v["auth"] == "chatgpt" and v["provider"] == "openai", "account")
    ensure(v["local_host"] is True, "code_mode_host")
    ensure(v["mode"] == job["mode"] and v["standalone"] == job["standalone"], "config")
    ensure(v["domain"]["allowed_domains"] == [SITES[job["doc"]]], "domain")
    ensure(v["model"] == MODEL and v["effort"] == EFFORT, "model")
    ensure(not any(v[k] for k in ("enabled", "unlisted", "configured_mcp",
                                  "unexpected_mcp", "tools")), "isolation")


def error_kind(msg):
    text = str(msg).lower()
    for token in ("usage_limit", "not supported", "invalid schema", "invalid_request",
                  "rate limit", "unauthorized", "reconnecting", "connection", "timeout",
                  "model", "stream", "error"):
        if token in text:
            return token
    return "unclassified"


def error_note(msg):
    # Never persist paths, API data or profile values from diagnostics.
    line = str(msg).splitlines()[0] if msg else ""
    if re.search(r"secret|bearer|token|authorization|sk-|key=|@|[/\\]|https?:|config\.toml", line, re.I):
        return error_kind(line)
    return re.sub(r"[A-Za-z0-9_-]{30,}", "<id>", line[:200])


class Log:
    def __init__(self, job, directory, plan):
        self.job, self.directory = job, directory
        self.info = dict(run_id=plan["run_id"], **job, freeze=plan["freeze"], preflight=now(),
                         cli="0.177.1", model=MODEL, effort=EFFORT, sha256=inputs(),
                         prompt_sha256=sha(task_text(job).encode()), started=None,
                         usage=None, reason="incomplete", errors=[], result=None)
        self.events, self.ids = [], {}
        self.types, self.items = Counter(), Counter()
        self.last, self.terminal = None, False

    def alias(self, raw):
        if not raw:
            return None
        return self.ids.setdefault(raw, "w" + str(len(self.ids) + 1))

    def item(self, item, begin):
        k = item["type"]
        self.items[k] += 1
        if k in ("web_search", "webSearch"):
            w = dict(item)
            w["id"] = self.alias(item.get("id"))
            self.events.append(dict(phase="begin" if begin else "end", id=w["id"], web=w))
            a = w.get("action") or {}
            url = a.get("url")
            if url and url.startswith(("https://", "http://")):
                ensure(urlsplit(url).hostname == SITES[self.job["doc"]], "out_of_scope_url")
        elif k == "error":
            self.info["errors"].append(error_note(item.get("message")))
        elif k in ("agent_message", "agentMessage") and not begin:
            self.last = item.get("text")
        elif k not in {"agent_message", "agentMessage", "reasoning", "plan", "userMessage",
                       "contextCompaction", "todo_list", "user_message"}:
            raise RuntimeError("unexpected_tool")

    def event(self, message):
        app = "method" in message
        t = message["method"] if app else message["type"]
        p = message.get("params", {}) if app else message
        self.types[t] += 1
        if t in {"turn.started", "turn/started"}:
            self.events.append({"phase": "start"})
        elif t in {"item.started", "item.completed", "item/started", "item/completed"}:
            self.item(p["item"], t.endswith("started"))
        elif t == "thread/tokenUsage/updated":
            self.info["usage"] = p["tokenUsage"]["total"]
        elif t == "account/rateLimits/updated":
            snapshot = p.get("rateLimits", {})
            windows = {name: {k: snapshot[name].get(k) for k in ("windowDurationMins", "usedPercent")}
                       for name in ("primary", "secondary") if isinstance(snapshot.get(name), dict)}
            self.info.setdefault("rate_windows", []).append(windows)
        elif t in {"turn.completed", "turn/finished", "turn/completed", "turn.failed"}:
            if not app:
                self.info["usage"] = p.get("usage")
            ok = p["turn"]["status"] == "completed" if app else t == "turn.completed"
            self.events.append({"phase": "completed" if ok else "failed"})
            self.terminal = True
            if not ok:
                self.info["errors"].append(error_kind(p))
        elif t == "error":
            self.info["errors"].append(error_note(p.get("message")))
        elif t == "model/rerouted":
            raise RuntimeError("model_rerouted")

    def finish(self):
        self.info.update(types=dict(self.types), items=dict(self.items), ended=now())
        if self.last:
            self.info["result"] = sha(self.last.encode())
            (self.directory / "answer.json").write_bytes(self.last.encode())
        save(self.directory / "events.json", self.events)
        save(self.directory / "run.json", self.info)


def via_exec(cwd, opts, log):
    with process(["app-server", "--stdio", *flags(opts)], cwd) as proc:
        guard(RPC(proc), cwd, log.job, log.info)
    schema = "result.schema.json"
    (Path(cwd) / schema).write_bytes((ROOT / schema).read_bytes())
    command = ["exec", "--skip-git-repo-check", "--ephemeral", "--ignore-user-config",
               "--sandbox", "read-only", "--json", "--output-schema", schema, *flags(opts, True), "-"]
    log.info["started"] = now()
    with process(command, cwd) as proc:
        proc.stdin.write(task_text(log.job))
        proc.stdin.close()
        for line in proc.stdout:
            log.event(json.loads(line))
        log.info["exit"] = proc.wait()
        ensure(log.info["exit"] == 0, "exec_error")


def metadata(rpc, tid, log):
    data = []
    params = {"threadId": tid}
    unavailable = 0
    try:
        while True:
            result = rpc.call("thread/metadata/list", params)
            unavailable += len(result.get("unavailableTurnIds", []))
            for r in result["data"]:
                record = r["record"]
                if record["type"] == "webSearch":
                    data.append({"id": log.alias(r.get("sourceItemId")), "record": record})
            if not result.get("nextCursor"):
                break
            params["cursor"] = result["nextCursor"]
        save(log.directory / "metadata.json", data)
        log.info["metadata"] = dict(entries=len(data), unavailable=unavailable)
    except RuntimeError as e:
        log.info["metadata"] = {"error": str(e)}


def via_app(cwd, opts, log):
    with process(["app-server", "--stdio", *flags(opts)], cwd) as proc:
        rpc = RPC(proc, experimental=True)
        guard(rpc, cwd, log.job, log.info)
        thread = rpc.call("thread/start", {"model": MODEL, "modelProvider": "openai",
                          "cwd": cwd, "ephemeral": True, "approvalPolicy": "never", "sandbox": "read-only"})
        tid = thread["thread"]["id"]
        log.info["session"] = dict(model=thread["model"], provider=thread["modelProvider"],
                                   effort=thread.get("reasoningEffort"), sandbox=thread["sandbox"]["type"],
                                   approval=thread["approvalPolicy"])
        ensure(thread["model"] == MODEL and thread["modelProvider"] == "openai", "app_model")
        ensure(thread["sandbox"]["type"] == "readOnly" and thread["approvalPolicy"] == "never",
               "app_sandbox")
        guard(rpc, cwd, log.job, log.info, tid)
        rpc.event = log.event
        log.info["started"] = now()
        rpc.call("turn/start", {"threadId": tid, "model": MODEL, "effort": EFFORT,
                                "input": [{"type": "text", "text": task_text(log.job)}],
                                "outputSchema": read(ROOT / "result.schema.json")})
        while not log.terminal:
            rpc.receive()
        log.info["turn_ended"] = now()
        metadata(rpc, tid, log)


def run(probe, retry_reason):
    ensure(not (LOCAL / "STOP").exists(), "stop")
    plan = read(ROOT / ("run-plan-q.json" if probe in PAIR else "run-plan-b.json"))
    job = (PAIR if probe in PAIR else MATRIX)[probe].copy()
    job["doc"] = "H" if job["task"] == "search" else job["task"]
    ensure(plan["inputs"] == inputs() and plan["prompts"][job["task"]] ==
           sha(task_text(job).encode()), "frozen_input_changed")
    if probe in PAIR:
        ensure(sha((ROOT / "search-pair.json").read_bytes()) == plan["pair_sha256"], "pair_changed")
    ensure(subprocess.check_output([BIN, "--version"], text=True, env=environment()).strip() ==
           "codex-cli 0.177.1", "version")
    root = LOCAL / "runs"
    root.mkdir(parents=True, exist_ok=True)
    previous = sorted(root.glob(f"{probe}-*"))
    prior = read(previous[-1] / "run.json") if previous else None
    repeat = prior is not None and prior["freeze"] == plan["freeze"]
    ensure(repeat == bool(retry_reason), "supply_reason_only_for_technical_retry")
    if repeat:
        ensure(prior["reason"] != "completed", "already_completed")
    job.update(attempt=len(previous) + 1, retry=retry_reason)
    d = root / f"{probe}-{job['attempt']:02}"
    d.mkdir()
    log = Log(job, d, plan)
    save(d / "run.json", log.info)
    began = monotonic()
    try:
        with tempfile.TemporaryDirectory(prefix="wka-lab-") as cwd:
            opts = config(job["mode"], job["doc"], job["standalone"])
            (via_exec if job["interface"] == "exec" else via_app)(cwd, opts, log)
            ensure(log.terminal and log.events[-1]["phase"] == "completed", "turn_incomplete")
            log.info["reason"] = "completed"
    except (RuntimeError, EOFError) as exc:
        log.info["reason"] = str(exc)
        raise
    finally:
        log.info["elapsed_with_preflight_s"] = round(monotonic() - began, 3)
        log.finish()
        print(d.name, log.info["reason"], log.info["elapsed_with_preflight_s"],
              log.info["items"], log.info["usage"], log.info["errors"], flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("rows", nargs="+", choices=MATRIX | PAIR)
    ap.add_argument("--retry-reason")
    args = ap.parse_args()
    for row in args.rows:
        run(row, args.retry_reason)
