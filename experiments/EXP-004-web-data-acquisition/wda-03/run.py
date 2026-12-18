"""Windows supervisor. Only this process commits complete worker replies."""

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

import win32job as job

from common import ROOT, Path, check, encode, imports, load, save, seal, sha

MB = 1024**2


def usec():
    return time.perf_counter_ns() // 1000


def disk(directory):
    return sum(p.stat().st_size for p in directory.rglob("*") if p.is_file())


def now():
    return datetime.datetime.now(datetime.UTC).isoformat(timespec="milliseconds")


def launch(engine, memory):
    h = job.CreateJobObject(None, "")
    lim = job.QueryInformationJobObject(h, job.JobObjectExtendedLimitInformation)
    lim["BasicLimitInformation"].update(
        LimitFlags=job.JOB_OBJECT_LIMIT_JOB_MEMORY
        | job.JOB_OBJECT_LIMIT_AFFINITY
        | job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        Affinity=15,
    )
    lim["JobMemoryLimit"] = memory
    job.SetInformationJobObject(h, job.JobObjectExtendedLimitInformation, lim)
    lim = job.QueryInformationJobObject(h, job.JobObjectExtendedLimitInformation)
    check(
        lim["JobMemoryLimit"] == memory
        and lim["BasicLimitInformation"]["Affinity"] == 15,
        "job_limits",
    )
    directory = Path(tempfile.mkdtemp(dir=ROOT / ".temp"))
    prefix = ROOT / {"docling": ".temp/d", "crawl": ".temp/c"}.get(engine, ".venv")
    libs = [str(prefix / "Lib/site-packages")]
    if engine == "docling":
        libs.append(str(Path(sys.base_prefix) / "Lib/site-packages"))
    env = dict(
        os.environ,
        TEMP=str(directory),
        TMP=str(directory),
        WDA_SITES=os.pathsep.join(libs),
        WDA_PREFIX=str(prefix),
        LITELLM_LOCAL_MODEL_COST_MAP="True",
        HF_HUB_OFFLINE="1",
        TRANSFORMERS_OFFLINE="1",
        HF_HUB_DISABLE_TELEMETRY="1",
        HF_HOME=str(directory / "hf"),
        DOCLING_ARTIFACTS_PATH=str(ROOT / ".temp/models"),
        CUDA_VISIBLE_DEVICES="",
        TOKENIZERS_PARALLELISM="false",
        CRAWL4_AI_BASE_DIRECTORY=str(directory),
        OMP_NUM_THREADS="1",
        OPENBLAS_NUM_THREADS="1",
        MKL_NUM_THREADS="1",
        PYTHONUTF8="1",
        PYTHONDONTWRITEBYTECODE="1",
    )
    start = usec()
    with open(".temp/" + engine + ".err", "ab") as log:
        proc = subprocess.Popen(
            [sys._base_executable, "-B", "-S", "worker.py"],
            env=env,
            stdin=-1,
            stdout=-1,
            stderr=log,
        )
    job.AssignProcessToJobObject(h, int(proc._handle))
    proc.stdin.write(b"attached\n")
    proc.stdin.flush()
    q = queue.Queue()

    def drain():
        for data in proc.stdout:
            q.put(data)
        q.put(None)

    threading.Thread(target=drain, daemon=True).start()
    return start, h, proc, q, directory


def accounting(h):
    a = job.QueryInformationJobObject(h, job.JobObjectBasicAndIoAccountingInformation)
    d = a["BasicInfo"]
    io = a["IoInfo"]
    return [
        (d["TotalUserTime"] + d["TotalKernelTime"]) // 10,
        io["ReadTransferCount"],
        io["WriteTransferCount"],
    ]


def batch(engine, inputs, limit=512 * MB, memory=6144 * MB, timeout=None):
    start, h, proc, q, directory = launch(engine, memory)
    previous = [0] * 3
    results = []
    try:
        for i, req in enumerate(inputs):
            at = now()
            if i:
                start = usec()
            budget = timeout or (300 if engine in ["all", "select"] else 120)
            peak = 0
            proc.stdin.write(encode(req) + b"\n")
            proc.stdin.flush()
            while True:
                try:
                    r = q.get(timeout=0.05)
                except queue.Empty:
                    r = b""
                used = disk(directory)
                peak = max(peak, used)
                if used > limit or (usec() - start) > budget * 1000000:
                    r = encode(
                        dict(
                            error="disk_limit" if used > limit else "timeout",
                            network=[],
                        )
                    )
                    job.TerminateJobObject(h, 9)
                if r != b"":
                    break
            elapsed = usec() - start
            after = accounting(h)
            cpu, read, written = [a - b for a, b in zip(after, previous)]
            previous = after
            info = job.QueryInformationJobObject(
                h, job.JobObjectExtendedLimitInformation
            )
            try:
                obj = json.loads(r) if r else dict(error="worker_exit", network=[])
            except ValueError:
                obj = dict(error="bad_stdout", network=[])
            log = dict(
                at=at,
                wall_us=elapsed,
                cpu_us=cpu,
                job_peak=info["PeakJobMemoryUsed"],
                temp_peak=peak,
                io_read=read,
                io_write=written,
                network=obj.pop("network"),
                denied_local=obj.pop("denied_local", []),
                **req,
            )
            results.append((log, obj))
            if "error" in obj and obj["error"] in (
                "worker_exit",
                "timeout",
                "disk_limit",
                "bad_stdout",
            ):
                break
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            job.TerminateJobObject(h, 10)
            proc.wait(timeout=4)
        job.TerminateJobObject(h, 10)
        for _ in range(100):
            info = job.QueryInformationJobObject(
                h, job.JobObjectBasicAccountingInformation
            )
            if not info["ActiveProcesses"]:
                break
            time.sleep(0.02)
        check(info["ActiveProcesses"] == 0, "orphan")
        for log, _ in results:
            log.update(remaining=0, processes=info["TotalProcesses"])
        h.Close()
        check(
            directory.resolve().parent == (ROOT / ".temp").resolve(),
            "temporary_directory",
        )
        shutil.rmtree(directory)
    return results


def guard():
    probes = []
    for name, expected in [
        ("network", "network_denied"),
        ("memory", "memory_denied"),
        ("disk", "disk_limit"),
        ("hang", "timeout"),
    ]:
        log, obj = batch(
            "probe",
            [dict(probe=name)],
            limit=128 * 1024 if name == "disk" else 512 * MB,
            timeout=2 if name == "hang" else 20,
            memory=96 * MB if name == "memory" else 6144 * MB,
        )[0]
        print(name, obj, log, flush=True)
        check(
            expected in obj.values() and (name != "hang" or log["processes"] >= 2),
            "guard " + name,
        )
        probes.append(dict(log, outcome=expected))
    save("checks/guard.json", probes)


series = {
    "html": ["lxml", "rust", "crawl"],
    "digital": ["plain", "pdfium", "docling"],
    "scan": ["plain", "all", "select"],
    "mixed": ["plain", "all", "select"],
}


def groups(stage, engines):
    for kind, variants in series.items():
        for engine in variants:
            if engine not in engines:
                continue
            ids = [
                k
                for k, m in manifest.items()
                if m["kind"] == kind
                and m["split"] == ("dev" if stage == "dev" else "blind")
            ]
            if stage == "dev":
                ids += [
                    k
                    for k, m in manifest.items()
                    if m["split"] == "integration"
                    and (
                        m["kind"] in ("html", "dom")
                        if kind == "html"
                        else m["kind"] == "pdf" and kind == "digital"
                    )
                ]
            yield kind, engine, ids


def run(stage, engines):
    check(len(load("checks/guard.json")) == 4, "guard")
    for key, m in imports().items():
        check(manifest[key] == m, "imports")
    for m in manifest.values():
        check(
            seal(Path(m["ref"]).read_bytes()) == {k: m[k] for k in ("bytes", "sha256")},
            "input",
        )
    check(
        sha(Path("manifest.json").read_bytes()) == load("freeze.json")["manifest"],
        "manifest",
    )
    folder = Path("results" if stage == "measure" else ".temp/dev")
    plan = list(groups(stage, engines))
    for run_no in [1, 2] if stage == "measure" else [0]:
        for kind, engine, ids in plan[::-1] if run_no == 2 else plan:
            key = f"{run_no}-{kind}-{engine}"
            path = folder / (key + ".json.gz")
            check(stage == "dev" or not path.exists(), "immutable " + key)
            sequence = ["D1-" + kind] + (ids[::-1] if run_no == 2 else ids)
            requests = [dict(id=k, engine=engine) for k in sequence]
            rows = []
            while len(rows) < len(requests):
                part = batch(engine, requests[len(rows) :])
                rows.extend(part)
                if len(rows) == 1 and part[0][1].get("error") and stage == "dev":
                    print(key, part[0], flush=True)
                    break
            summary = []
            for i, (log, obj) in enumerate(rows):
                log.update(
                    phase="cold" if i == 0 else "warm",
                    series=kind,
                    run=run_no,
                    input_bytes=manifest[log["id"]]["bytes"],
                    raw_bytes=len(encode(obj["raw"])) if "raw" in obj else 0,
                    record_bytes=len(encode(obj["record"])) if "record" in obj else 0,
                    error=obj.get("error"),
                )
                if log["network"]:
                    save(".temp/blocked-" + key + ".json.gz", rows)
                    raise RuntimeError("network event")
                summary.append(log["error"] or len(obj["record"]["blocks"]))
            save(path, rows)
            print(
                key,
                summary
                if not run_no
                else (len(rows), sum(isinstance(x, str) for x in summary)),
                sum(row[0]["wall_us"] for row in rows),
                flush=True,
            )


if __name__ == "__main__":
    manifest = load("manifest.json")
    if sys.argv[1] == "guard":
        guard()
    elif sys.argv[1] in ("dev", "measure"):
        run(sys.argv[1], sys.argv[2:] or {x for a in series.values() for x in a})
    else:
        raise ValueError("guard/dev/measure")
