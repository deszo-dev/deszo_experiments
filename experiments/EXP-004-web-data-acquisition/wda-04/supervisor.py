"""Windows Job, bounded cold/warm JSONL sessions, no extraction code in parent."""

import datetime
import json
import os
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import win32job as job

from common import ROOT, dump, require, save

MIB = 1024**2
LIMITS = dict(cpu_mask=15, job_bytes=6144 * MIB, temp_bytes=512 * MIB, wall_ms=120000)
CODE = {"extract": ["extract.py", "adapters.py"], "reopen": ["reopen.py"], "probe": []}


def sandbox(folder, mode):
    # No corpus, generator, tests or reference files in the worker's directory.
    for name in ["common.py", "worker.py", "packet.py", *CODE[mode]]:
        shutil.copyfile(ROOT / name, folder / name)
    base = ROOT / ".venv"
    env = {
        k: os.environ[k]
        for k in (
            "SystemRoot",
            "WINDIR",
            "COMSPEC",
            "PROCESSOR_ARCHITECTURE",
            "NUMBER_OF_PROCESSORS",
            "PATH",
        )
        if k in os.environ
    }
    env.update(
        TEMP=str(folder),
        TMP=str(folder),
        HOME=str(folder),
        USERPROFILE=str(folder),
        LOCALAPPDATA=str(folder),
        APPDATA=str(folder),
        WDA_SITE=str(base / "Lib/site-packages"),
        WDA_ENV=str(base),
        CRAWL4_AI_BASE_DIRECTORY=str(folder),
        LITELLM_LOCAL_MODEL_COST_MAP="True",
        HF_HUB_OFFLINE="1",
        TRANSFORMERS_OFFLINE="1",
        HF_HUB_DISABLE_TELEMETRY="1",
        CUDA_VISIBLE_DEVICES="",
        TOKENIZERS_PARALLELISM="false",
        OMP_NUM_THREADS="1",
        OPENBLAS_NUM_THREADS="1",
        MKL_NUM_THREADS="1",
    )
    return env


def attach(memory):
    h = job.CreateJobObject(None, "")
    info = job.QueryInformationJobObject(h, job.JobObjectExtendedLimitInformation)
    info["BasicLimitInformation"].update(
        LimitFlags=job.JOB_OBJECT_LIMIT_JOB_MEMORY
        | job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | job.JOB_OBJECT_LIMIT_AFFINITY
        | job.JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        Affinity=LIMITS["cpu_mask"],
        ActiveProcessLimit=1,
    )
    info["JobMemoryLimit"] = memory
    job.SetInformationJobObject(h, job.JobObjectExtendedLimitInformation, info)
    info = job.QueryInformationJobObject(h, job.JobObjectExtendedLimitInformation)
    require(
        info["JobMemoryLimit"] == memory
        and info["BasicLimitInformation"]["Affinity"] == 15
        and info["BasicLimitInformation"]["ActiveProcessLimit"] == 1,
        "job_setup",
    )
    return h


def resources(h):
    a = job.QueryInformationJobObject(h, job.JobObjectBasicAndIoAccountingInformation)
    cpu = a["BasicInfo"]
    io = a["IoInfo"]
    return [
        (cpu["TotalKernelTime"] + cpu["TotalUserTime"]) // 10,
        io["ReadTransferCount"],
        io["WriteTransferCount"],
    ]


def session(mode, requests, limits):
    base = ROOT / ".temp"
    base.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=base) as tmp:
        folder = Path(tmp)
        env = sandbox(folder, mode)
        h = attach(limits["job_bytes"])
        peak = 0
        start = time.perf_counter_ns()
        proc = subprocess.Popen(
            [sys._base_executable, "-I", "-B", "-S", "-X", "utf8", "worker.py", mode],
            stdin=-1,
            stdout=-1,
            stderr=subprocess.DEVNULL,
            cwd=folder,
            env=env,
        )
        results = []
        try:
            job.AssignProcessToJobObject(h, int(proc._handle))
            proc.stdin.write(b"job\n")
            proc.stdin.flush()
            stream = queue.Queue()

            def drain():
                for line in proc.stdout:
                    stream.put(line)
                stream.put(None)

            def send(payload):
                try:
                    proc.stdin.write(payload)
                    proc.stdin.flush()
                except (BrokenPipeError, OSError):
                    stream.put(None)

            threading.Thread(target=drain, daemon=True).start()
            previous = [0] * 3
            for n, req in enumerate(requests):
                payload = dump(req) + b"\n"
                now = datetime.datetime.now(datetime.UTC).isoformat(
                    timespec="milliseconds"
                )
                if n:
                    start = time.perf_counter_ns()
                thread = threading.Thread(target=send, args=(payload,), daemon=True)
                thread.start()
                error = None
                while True:
                    try:
                        data = stream.get(timeout=0.03)
                    except queue.Empty:
                        data = b""
                    try:
                        used = sum(
                            p.stat().st_size for p in folder.rglob("*") if p.is_file()
                        )
                    except FileNotFoundError:
                        used = 0
                    elapsed = (time.perf_counter_ns() - start) // 1000
                    peak = max(peak, used)
                    if peak > limits["temp_bytes"]:
                        error = "disk_limit"
                    elif elapsed > limits["wall_ms"] * 1000:
                        error = "timeout"
                    elif data is None:
                        error = "worker_exit"
                    if error:
                        job.TerminateJobObject(h, 9)
                        data = None
                        break
                    if data:
                        break
                thread.join(2)
                after = resources(h)
                cpu, rd, wr = [a - b for a, b in zip(after, previous)]
                previous = after
                try:
                    response = dict(error=error) if not data else json.loads(data)
                except ValueError:
                    response = dict(error="bad_stdout")
                    error = "bad_stdout"
                job_peak = job.QueryInformationJobObject(
                    h, job.JobObjectExtendedLimitInformation
                )["PeakJobMemoryUsed"]
                denied = response.pop("denied", [])
                # Crawl4AI imports can probe an IPv6 loopback bind and Windows version.
                # All such calls are denied and counted. No network connection is permitted.
                if mode != "probe":
                    require(
                        set(denied) <= {"socket.bind", "subprocess.Popen"}, "network"
                    )
                log = dict(
                    at=now,
                    phase="cold" if not n else "warm",
                    wall_us=elapsed,
                    cpu_us=cpu,
                    job_peak=job_peak,
                    temp_peak=peak,
                    io_read=rd,
                    io_write=wr,
                    input_bytes=len(payload),
                    output_bytes=len(data) if data else 0,
                    denied=denied,
                    error=response.get("error"),
                )
                results.append((log, response))
                if error:
                    break
        finally:
            try:
                proc.stdin.close()
            except BrokenPipeError:
                pass
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                job.TerminateJobObject(h, 10)
                proc.wait(timeout=3)
            job.TerminateJobObject(h, 10)
            for _ in range(100):
                stats = job.QueryInformationJobObject(
                    h, job.JobObjectBasicAccountingInformation
                )
                if not stats["ActiveProcesses"]:
                    break
                time.sleep(0.02)
            h.Close()
            proc.stdout.close()
            require(not stats["ActiveProcesses"], "orphan")
            for log, _ in results:
                log.update(remaining=0, processes=stats["TotalProcesses"])
        return results


def batch(mode, requests):
    # Failure of one worker never retries its input or loses unvisited requests.
    index = 0
    while index < len(requests):
        run = session(mode, requests[index:], LIMITS)
        require(run, "empty_session")
        yield from run
        index += len(run)


def guard():
    checks = {}
    for name, expected, options in [
        ("memory", "memory_limit", dict(job_bytes=80 * MIB)),
        ("disk", "disk_limit", dict(temp_bytes=256 * 1024)),
        ("hang", "timeout", dict(wall_ms=450)),
        ("network", "network_denied", {}),
    ]:
        limits = {**LIMITS, **options}
        [(cost, reply)] = session("probe", [dict(probe=name)], limits)
        got = reply.get("probe", reply.get("error"))
        require(
            got == expected and not cost["remaining"] and cost["processes"] == 1,
            name + ":" + str(got),
        )
        checks[name] = dict(expected=expected, observed=got, cost=cost, limits=limits)
    save(ROOT / "checks/guard.json", checks)
    print({name: value["observed"] for name, value in checks.items()})


if __name__ == "__main__":
    guard()
