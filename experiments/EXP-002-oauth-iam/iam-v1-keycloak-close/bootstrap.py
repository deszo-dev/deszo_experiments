"""Bounded bootstrap for subsequent isolated D0 runs on a contended host."""

import subprocess
from provider_v1 import DISCOVERY, lab, require


def start(stack, log):
    """Serialize cold JVM startup inside the same already-checked Compose project."""
    require(
        stack.run_id.startswith(("iamv1kc-k5-", "iamv1kc-short-")), "supplement_only"
    )
    original = stack.compose
    staged = False

    def compose(*args, **kw):
        nonlocal staged
        if args == ("up", "--detach", "--no-build", "--pull", "never") and not staged:
            staged = True
            log.event("upstream_start")
            original(*args, "db", "gateway", "up", timeout=125)
            upstream = original("ps", "-aq", "up")
            require(bool(upstream), "upstream_missing")
            # Existing lab readiness API expects an app ID to watch for premature exit.
            stack.containers = {"app": {"id": upstream}}
            stack.ready(lab.UP + "/realms/alpha" + DISCOVERY, 420)
            log.event("upstream_ready")
        return original(*args, **kw)

    stack.compose = compose
    try:
        stack.start()
        require(staged, "bootstrap")
    finally:
        stack.compose = original


def diagnostics(stack):
    """Only collect allow-listed classes and state flags, never raw messages or lines."""
    out = {}
    for cid in stack.list_owned("container"):
        name, state, exitcode, oom = lab.docker(
            "inspect",
            "--format",
            '{{index .Config.Labels "com.docker.compose.service"}} {{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}',
            cid,
        ).split()
        if name not in ("app", "up", "gateway", "db"):
            continue
        out[name] = {
            "running": state == "running",
            "exit": int(exitcode),
            "oom": oom == "true",
        }
        if state != "exited" or name not in ("app", "up"):
            continue
        r = subprocess.run(
            [*lab.BASE, "logs", "--tail", "180", cid], capture_output=True, timeout=20
        )
        flags = (
            "timeout",
            "timed out",
            "liquibase",
            "rollback",
            "outofmemory",
            "configurationexception",
            "constraintviolation",
            "invalid value",
            "illegalargumentexception",
            "failed to import",
            "unable to acquire",
            "connection refused",
            "failed to start",
            "unknown option",
            "accessdenied",
            "psqlexception",
            "transaction is not active",
            "arjuna",
            "databaseexception",
            "failed to obtain",
            "datasource",
            "jdbcexception",
        )
        data = (r.stdout + r.stderr).lower()
        out[name]["signals"] = [k for k in flags if k.encode() in data]
    return out
