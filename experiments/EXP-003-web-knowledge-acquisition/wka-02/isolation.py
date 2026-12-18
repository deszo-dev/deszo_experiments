"""One disposable client per blind check. Only this module starts a model."""

import tempfile
import threading
import time
import subprocess

from contract import HERE, VAULT, DECISION, check, dump, load, parse, sha
from common import utc
import transport as t

CLI = "codex-cli 0.178.0-alpha.5"
BIN_SHA = "99abe8e68b162c0fea1b4ebd536bd71d15bfb573f5fd884bc1782c8b2cbc1a44"
LIMIT = 73
t.BASE = "Проверяй одну запись по выданному материалу. Соблюдай структуру ответа."
t.CLI = CLI
t.VAULT = VAULT


def verify_cli():
    check(
        t.version() == CLI and sha(t.Path(t.client.BIN).read_bytes()) == BIN_SHA,
        "client",
    )


def instructions(kind, credit):
    prompt = (HERE / ("assessor.txt" if kind == "judge" else "prompt.txt")).read_text(
        "utf8"
    )
    if credit:
        prompt += "\nАтрибуция материала, только для сведения. " + credit
    return prompt


def attempt(raw, kind, credit, guard):
    prompt = instructions(kind, credit)
    check(
        len(raw) + len(prompt.encode()) + len(dump(DECISION)) + 16384 + t.MAX_OUTPUT
        < 62259,
        "window",
    )
    log = dict(
        kind=kind,
        started=utc(),
        sent=False,
        completed=False,
        usage=None,
        errors=[],
        request_sha=sha(raw),
        prompt_sha=sha(prompt.encode()),
        schema_sha=sha(dump(DECISION)),
        cli=CLI,
        model=t.MODEL,
        effort=t.EFFORT,
    )
    cap = t.Capture(log, raw)
    tick, sent, status = time.monotonic(), None, "incomplete"
    expired = threading.Event()
    try:
        with tempfile.TemporaryDirectory(prefix="wka-") as cwd, t.client.process(
            ["app-server", "--stdio", *t.client.flags(t.settings())], cwd
        ) as proc:

            def terminate():
                expired.set()
                if proc.poll() is None:
                    proc.terminate()

            timer = threading.Timer(t.TIMEOUT, terminate)
            timer.start()
            try:
                rpc = t.client.RPC(proc, True)
                status = "meter"
                log["quota"] = t.quota(rpc)
                if log["quota"] >= LIMIT:
                    status = "budget"
                else:
                    status = "setup"
                    tid, log["config"] = t.start(rpc, cwd, prompt)
                    log["session_sha"] = sha(tid.encode())
                    rpc.event = cap.event
                    guard()
                    sent = time.monotonic()
                    log.update(sent=True, submitted=utc())
                    status = "unknown"
                    rpc.call(
                        "turn/start",
                        dict(
                            threadId=tid,
                            model=t.MODEL,
                            effort=t.EFFORT,
                            environments=[],
                            runtimeWorkspaceRoots=[],
                            input=[dict(type="text", text=raw.decode())],
                            outputSchema=DECISION,
                        ),
                    )
                    while not cap.done:
                        rpc.receive()
                    t.require(not list(t.Path(cwd).iterdir()), "filesystem activity")
                    if log["completed"]:
                        t.require(
                            log.get("echo") == log["request_sha"]
                            and cap.events["turn/started"] == 1
                            and cap.events["turn/completed"] == 1,
                            "event chain",
                        )
                        t.require(len(cap.messages) == 1, "messages")
                        status = "ok"
            finally:
                timer.cancel()
    except t.IsolationError as e:
        status = "isolation"
        log["errors"].append(str(e))
    except (
        OSError,
        EOFError,
        RuntimeError,
        ValueError,
        TypeError,
        KeyError,
        subprocess.SubprocessError,
    ) as e:
        if "Unexpected server request" in str(e):
            status = "isolation"
        log["errors"].append(type(e).__name__)
    if expired.is_set():
        status = "timeout"
    answer = (cap.messages[-1] if cap.messages else "").encode()
    if status == "ok":
        usage = log["usage"]
        if (
            not usage
            or log.get("window") != 62259
            or not 0 < usage["totalTokens"] < log["window"]
            or usage["inputTokens"] + usage["outputTokens"] != usage["totalTokens"]
        ):
            status = "usage"
        elif len(answer) > 98304 or usage["outputTokens"] > t.MAX_OUTPUT:
            status = "overflow"
        else:
            try:
                parse(answer, load(raw))
            except (ValueError, TypeError, RecursionError):
                status = "schema"
    log.update(
        status=status,
        answer_sha=sha(answer),
        events=dict(cap.events),
        items=cap.items,
        ended=utc(),
        elapsed_ms=round((time.monotonic() - tick) * 1000),
        turn_ms=round((time.monotonic() - sent) * 1000) if sent else 0,
    )
    return log, answer


def audit(log, answer, raw, kind, credit):
    check(
        log["cli"] == CLI
        and log["model"] == t.MODEL
        and log["effort"] == t.EFFORT
        and log["request_sha"] == sha(raw)
        and log["answer_sha"] == sha(answer)
        and log["schema_sha"] == sha(dump(DECISION))
        and log["kind"] == kind
        and log["prompt_sha"] == sha(instructions(kind, credit).encode()),
        "receipt",
    )
    if log["sent"]:
        cfg = log["config"]
        check(
            log["quota"] < LIMIT
            and cfg["mode"] == "disabled"
            and cfg["auth"] == "chatgpt"
            and cfg["provider"] == "openai"
            and not any(
                cfg[name]
                for name in (
                    "enabled",
                    "unlisted",
                    "tools",
                    "network",
                    "environment",
                    "configured_mcp",
                    "unexpected_mcp",
                    "standalone",
                    "local_host",
                    "domain",
                )
            )
            and all(
                i in ("userMessage", "agentMessage", "reasoning")
                for _, i in log["items"]
            ),
            "client state",
        )
    if log["completed"]:
        check(
            log["sent"]
            and log["echo"] == sha(raw)
            and log["events"]["turn/completed"] == 1
            and log["events"]["turn/started"] == 1,
            "events",
        )
    if log["status"] == "ok":
        u = log["usage"]
        check(
            log["completed"]
            and 0 <= u["cachedInputTokens"] <= u["inputTokens"]
            and log["window"] == 62259
            and 0 < u["totalTokens"] < log["window"]
            and u["totalTokens"] == u["inputTokens"] + u["outputTokens"]
            and 0 <= u["outputTokens"] <= t.MAX_OUTPUT
            and len(answer) <= 98304,
            "usage",
        )
        return parse(answer, load(raw))
