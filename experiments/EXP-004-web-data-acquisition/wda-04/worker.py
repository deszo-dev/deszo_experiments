"""JSONL worker copied to a private directory. Parent attaches the Job before release."""

import sys

if __name__ != "__main__" or sys.stdin.buffer.readline() != b"job\n":
    raise SystemExit(2)

import json
import os
import site
import time
from pathlib import Path

sys.path.insert(0, str(Path.cwd()))
from common import dump, offline, require

events = offline()
mode = sys.argv[1]
if mode == "extract":
    site.addsitedir(os.environ["WDA_SITE"])
    sys.prefix = os.environ["WDA_ENV"]
    from extract import compute
elif mode == "reopen":
    from reopen import reopen

    require(not {"extract", "adapters"}.intersection(sys.modules), "independence")


def run(req):
    if mode == "extract":
        packet = req["packet"]
        out = {}
        costs = {}
        # Full pass serves A and B, then C independently starts with a one-year request.
        for phase in ("full", "initial", "extend"):
            cp = time.process_time_ns()
            at = time.perf_counter_ns()
            val = compute(
                packet,
                req["profile"],
                req["initial" if phase == "initial" else "both"],
                out.get("initial") if phase == "extend" else None,
            )
            elapsed = (time.perf_counter_ns() - at) // 1000
            cpu = (time.process_time_ns() - cp) // 1000
            costs[phase] = dict(
                wall_us=elapsed, cpu_us=cpu, output_bytes=len(dump(val))
            )
            out[phase] = val
        return dict(outputs=out, costs=costs)
    if mode == "reopen":
        result = {}
        for phase, rows in req["pages"].items():
            try:
                receipt = reopen(
                    req["packet"],
                    rows,
                    req["initial" if phase == "initial" else "both"],
                )
            except (ValueError, KeyError, TypeError) as exc:
                receipt = dict(error=str(exc))
            result[phase] = receipt
        return dict(reopened=result)
    probe = req["probe"]
    if probe == "hang":
        time.sleep(30)
    if probe == "memory":
        try:
            buf = bytearray(150 * 1024**2)
            del buf
        except MemoryError:
            return dict(probe="memory_limit")
    if probe == "disk":
        Path("probe.dat").write_bytes(bytes(512 * 1024))
        time.sleep(30)
    if probe == "network":
        import socket

        try:
            socket.create_connection(("127.0.0.1", 9), timeout=0.1)
        except PermissionError:
            return dict(probe="network_denied")
    raise ValueError("unguarded")


for line in sys.stdin.buffer:
    try:
        result = run(json.loads(line))
    except Exception as exc:
        result = dict(error=type(exc).__name__ + ":" + str(exc)[:160])
    result["denied"] = events[:]
    events.clear()
    sys.stdout.buffer.write(dump(result) + b"\n")
    sys.stdout.buffer.flush()
