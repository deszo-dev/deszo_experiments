"""One ephemeral App Server thread per process. No corpus or evaluator imports."""

from collections import Counter
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit

from common import HERE, ROOT, SCHEMA, VAULT, check, dump, packet, parse, sha, utc

sys.path.append(str(ROOT / "wka-00"))
import client  # noqa: E402

CLI = "codex-cli 0.177.1"
MODEL, EFFORT = "gpt-6.3-astra", "low"
TIMEOUT = 240
WINDOW = 65536
MAX_OUTPUT = 12288
WEEK_STOP = 59
AGENTS = "d7b77d762a4c26c9bd9c478a0a1873608a454f4311d7a8ad4e9cbe0522c76eb7"
OFF = (
    "sleep_tool goals sqlite unbounded_connection_retries mcp_connection_sharing "
    "tool_suggest daemon_auto_start"
).split()
BASE = "Работай как изолированный извлекатель. Только заданная структура ответа."


class IsolationError(Exception):
    pass


class BudgetStop(Exception):
    pass


def require(condition, why):
    if not condition:
        raise IsolationError(why)


def version():
    result = (
        subprocess.check_output([client.BIN, "--version"], timeout=20).decode().strip()
    )
    require(result == CLI, "cli")
    return result


def settings():
    opts = client.config("disabled", "H", False)
    del opts["tools.web_search.allowed_domains"]
    opts.update({"features." + key: False for key in [*OFF, "code_mode_host"]})
    opts.update(
        {
            "include_" + k: False
            for k in (
                "apps_instructions",
                "collaboration_mode_instructions",
                "environment_context",
                "environment_context_time",
                "permissions_instructions",
            )
        }
    )
    opts.update(
        model=MODEL,
        model_reasoning_effort=EFFORT,
        model_context_window=WINDOW,
        service_tier="default",
        allow_login_shell=False,
        developer_instructions="",
        notify=[],
        log_dir=str(VAULT / "client-logs"),
        sqlite_home=str(VAULT / "client-state"),
    )
    opts["analytics.enabled"] = False
    return opts


def quota(rpc):
    config = rpc.call("config/read", {})["config"]
    dest = urlsplit(config["chatgpt_base_url"])
    require(
        dest.scheme == "https"
        and dest.hostname == "chatgpt.com"
        and not config.get("openai_base_url")
        and not config.get("model_providers")
        and not config.get("model_instructions_file")
        and not config.get("instructions")
        and not config.get("developer_instructions")
        and config["history"]["persistence"] == "none"
        and config["project_doc_max_bytes"] == 0
        and not config["include_environment_context"]
        and config["model_context_window"] == WINDOW
        and not config.get("notify"),
        "config",
    )
    rates = rpc.call("account/rateLimits/read", {})["rateLimits"]
    primary = rates["primary"]
    require(
        primary["windowDurationMins"] == 10080 and not rates.get("secondary"),
        "quota window",
    )
    return primary["usedPercent"]


def start(rpc, cwd, prompt):
    args = dict(
        model=MODEL,
        modelProvider="openai",
        cwd=cwd,
        approvalPolicy="never",
        sandbox="read-only",
        ephemeral=True,
        environments=[],
        runtimeWorkspaceRoots=[],
        dynamicTools=[],
        selectedCapabilityRoots=[],
        allowProviderModelFallback=False,
        baseInstructions=BASE,
        developerInstructions=prompt,
    )
    result = rpc.call("thread/start", args)
    tid = result["thread"]["id"]
    sources = [sha(Path(path).read_bytes()) for path in result["instructionSources"]]
    require(sources in [[], [AGENTS]], "instructions")
    require(
        result["model"] == MODEL
        and result["reasoningEffort"] == EFFORT
        and result["modelProvider"] == "openai"
        and result["thread"]["ephemeral"]
        and not result["runtimeWorkspaceRoots"]
        and result["sandbox"] == dict(type="readOnly", networkAccess=False)
        and result["approvalPolicy"] == "never"
        and result["serviceTier"] == "default",
        "thread",
    )
    cfg = client.inspect(rpc, cwd, tid)
    require(
        cfg["mode"] == "disabled"
        and cfg["auth"] == "chatgpt"
        and cfg["provider"] == "openai"
        and cfg["model"] == MODEL
        and cfg["effort"] == EFFORT
        and not any(
            cfg[k]
            for k in (
                "enabled",
                "unlisted",
                "standalone",
                "local_host",
                "configured_mcp",
                "unexpected_mcp",
                "tools",
                "domain",
            )
        ),
        "capabilities",
    )
    features = {
        f["name"]: f["enabled"]
        for f in rpc.pages("experimentalFeature/list", threadId=tid)
    }
    require(all(features.get(k) is False for k in OFF), "features")
    require(not list(Path(cwd).iterdir()), "nonempty directory")
    return tid, dict(cfg, sources=sources, environment=[], network=False, off=OFF)


def error_code(msg):
    s = str(msg).lower()
    for word in [
        "rate limit",
        "usage_limit",
        "connection",
        "invalid schema",
        "context_length",
        "timeout",
        "not supported",
        "reconnect",
        "unauthorized",
        "stream",
        "refusal",
        "code mode",
        "code_mode",
        "window",
    ]:
        if word in s:
            return word
    return "other"


class Capture:
    def __init__(self, log, raw):
        self.log = log
        self.raw = raw
        self.messages = []
        self.events = Counter()
        self.items = []
        self.done = False

    def event(self, msg):
        name = msg["method"]
        v = msg["params"]
        self.events[name] += 1
        if name in ("item/started", "item/completed"):
            item = v["item"]
            kind = item["type"]
            self.items.append([name, kind])
            require(
                kind in ("reasoning", "userMessage", "agentMessage"), "forbidden action"
            )
            if name == "item/completed":
                if kind == "userMessage":
                    content = item["content"]
                    require(
                        len(content) == 1
                        and content[0]["type"] == "text"
                        and content[0]["text"].encode() == self.raw,
                        "payload",
                    )
                    self.log["echo"] = sha(content[0]["text"].encode())
                if kind == "agentMessage":
                    self.messages.append(item["text"])
        elif name == "thread/tokenUsage/updated":
            u = v["tokenUsage"]
            self.log["window"] = u["modelContextWindow"]
            self.log["usage"] = u["total"]
        elif name == "turn/completed":
            self.done = True
            self.log["completed"] = v["turn"]["status"] == "completed"
            if not self.log["completed"]:
                self.log["errors"].append(error_code(v))
        elif name == "error":
            self.log["errors"].append(error_code(v))
        elif name in ("model/rerouted", "thread/compacted") or name.startswith(
            ("item/command", "item/mcp", "item/file")
        ):
            raise IsolationError("forbidden event")


def classify(log, raw, answer):
    if log["failure"]:
        return log["failure"]
    if not log["completed"]:
        return "window" if "context_length" in log["errors"] else "transport"
    if len(answer) > 98304 or (log["usage"] or {}).get("outputTokens", 0) > MAX_OUTPUT:
        return "overflow"
    if not answer:
        return "empty"
    try:
        parse(answer, packet(raw))
    except (ValueError, TypeError, RecursionError) as e:
        return "schema" if type(e) is ValueError else "json"
    return "ok"


def one(raw, credit, stop, attempt):
    packet(raw)
    prompt = (HERE / "prompt.txt").read_text("utf8")
    if credit:
        prompt += "\nАтрибуция материала, только для сведения. " + credit
    log = dict(
        attempt=attempt,
        started=utc(),
        sent=False,
        completed=False,
        usage=None,
        errors=[],
        failure=None,
        request_sha=sha(raw),
        prompt_sha=sha(prompt.encode()),
        schema_sha=sha(dump(SCHEMA)),
        cli=CLI,
        model=MODEL,
        effort=EFFORT,
    )
    check(
        len(raw) + len(prompt.encode()) + len(dump(SCHEMA)) + 16384 + MAX_OUTPUT
        < WINDOW,
        "window",
    )
    cap = Capture(log, raw)
    timed_out = threading.Event()
    tick = time.monotonic()
    sent_at = None
    try:
        with (
            tempfile.TemporaryDirectory(prefix="wka-") as cwd,
            client.process(
                ["app-server", "--stdio", *client.flags(settings())], cwd
            ) as p,
        ):

            def kill():
                timed_out.set()
                if p.poll() is None:
                    p.terminate()

            timer = threading.Timer(TIMEOUT, kill)
            timer.start()
            try:
                rpc = client.RPC(p, True)
                log["quota"] = quota(rpc)
                if log["quota"] >= WEEK_STOP:
                    log["failure"] = "budget"
                else:
                    tid, log["config"] = start(rpc, cwd, prompt)
                    log["session_sha"] = sha(tid.encode())
                    rpc.event = cap.event
                    stop()
                    sent_at = time.monotonic()
                    log.update(sent=True, submitted=utc())
                    rpc.call(
                        "turn/start",
                        dict(
                            threadId=tid,
                            model=MODEL,
                            effort=EFFORT,
                            environments=[],
                            runtimeWorkspaceRoots=[],
                            input=[dict(type="text", text=raw.decode())],
                            outputSchema=SCHEMA,
                        ),
                    )
                    while not cap.done:
                        rpc.receive()
                    if log["completed"]:
                        require(
                            log.get("echo") == log["request_sha"]
                            and cap.events["turn/started"] == 1
                            and cap.events["turn/completed"] == 1,
                            "event chain",
                        )
                    require(not list(Path(cwd).iterdir()), "filesystem activity")
            finally:
                timer.cancel()
    except BudgetStop:
        log["failure"] = "budget"
    except IsolationError as e:
        log["failure"] = "isolation"
        log["errors"].append(str(e))
    except (OSError, EOFError, RuntimeError) as e:
        log["failure"] = "transport"
        if "Unexpected server request" in str(e):
            log["failure"] = "isolation"
        log["errors"].append(
            str(e) if isinstance(e, RuntimeError) else type(e).__name__
        )
    except Exception as e:
        log["failure"] = "guard"
        log["errors"].append(type(e).__name__)
    if timed_out.is_set():
        log["failure"] = "timeout"
    answer = (cap.messages[-1] if cap.messages else "").encode()
    log.update(
        events=dict(cap.events),
        items=cap.items,
        answer_sha=sha(answer),
        messages=len(cap.messages),
        ended=utc(),
        elapsed=round(time.monotonic() - tick, 3),
        seconds=round(time.monotonic() - sent_at, 3) if sent_at else 0,
    )
    log["status"] = classify(log, raw, answer)
    return log, answer
