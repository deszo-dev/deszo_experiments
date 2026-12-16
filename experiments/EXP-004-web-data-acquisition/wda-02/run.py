"""One isolated batch. Run via launch.py. Refuse other networks and partial gates."""
from contextlib import ExitStack
from importlib.metadata import distributions
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import os
import platform
import resource
import select
import socket
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit

import psutil
from fixtures import HERE, BASE, LIMITS, graphs, schedule, digest
from gate import Control, us

OUT = Path("/out")


def cpu():
    child = resource.getrusage(resource.RUSAGE_CHILDREN)
    return time.process_time_ns()//1000 + round((child.ru_utime+child.ru_stime)*1e6)


def storage(folder):
    return sum(p.stat().st_size for p in folder.rglob("*") if p.is_file())


def isolation():
    interfaces = [name for _, name in socket.if_nameindex()]
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    assert interfaces == ["lo"] and not int(status["CapEff"], 16)
    assert int(status["NoNewPrivs"]) == 1 and os.getuid() == 10001
    assert not Path("/var/run/docker.sock").exists()
    assert not Path("/proc/net/route").read_text().splitlines()[1:]
    return dict(interfaces=interfaces, uid=os.getuid(), capabilities=status["CapEff"].strip(),
                no_new_privileges=True, ipv4_routes=[], origin="AF_UNIX socketpair, pass_fds only to origin",
                cgroup={p: Path("/sys/fs/cgroup", p).read_text().strip()
                        for p in ("cpu.max", "pids.max", "memory.max")})


def environment():
    shell, = Path("/opt/browsers").glob("chromium_headless_shell-*/**/chrome-headless-shell")
    return dict(isolation=isolation(), os=platform.platform(), python=sys.version,
                packages=sorted(d.name+"=="+d.version for d in distributions()),
                shell_version=subprocess.check_output([shell, "--version"], text=True).strip(),
                binaries={str(p): digest(p.read_bytes()) for p in (shell, Path(sys.executable))})


async def smoke():
    """No navigations. Exercise the pinned imports, empty scheduler and browser."""
    import httpx
    from crawl4ai import AsyncWebCrawler, BrowserConfig
    from crawl4ai.deep_crawling import BFSDeepCrawlStrategy
    from worker import Trial, FLAGS, scrapy_bfs
    with httpx.Client(trust_env=False, follow_redirects=False) as client:
        assert client.build_request("GET", BASE+"/").method == "GET"
    t = Trial(dict(starts=[], dir="/tmp", probe=None, scope=[BASE], depth=0))
    await scrapy_bfs(t)
    assert t.states[-1]["finish_reason"] == "finished"
    bfs = BFSDeepCrawlStrategy(max_depth=2, max_pages=12)
    bfs.cancel()
    assert bfs.cancelled
    cfg = BrowserConfig(headless=True, verbose=False, user_agent="WDA02", extra_args=FLAGS)
    cfg.chrome_channel = ""
    async with AsyncWebCrawler(config=cfg) as crawler:
        manager = crawler.crawler_strategy.browser_manager
        assert manager.playwright.request
        return manager.browser.version


def getline(worker, timeout):
    if not select.select([worker.stdout], [], [], timeout)[0]:
        raise TimeoutError(worker.args)
    line = worker.stdout.readline()
    if not line:
        raise RuntimeError((worker.args, worker.poll()))
    return line


def peak_sample(proc, folder, stop, peaks):
    while not stop.is_set():
        try:
            workers = [proc, *proc.children(recursive=True)]
            rss = sum(w.memory_info().rss for w in workers)
            peaks["sample_rss"] = max(peaks["sample_rss"], rss)
            peaks["sample_disk"] = max(peaks["sample_disk"], storage(folder))
        except (psutil.NoSuchProcess, FileNotFoundError):
            pass
        stop.wait(.02)


def line(path, row):
    with path.open("ab") as f:
        f.write((json.dumps(row, sort_keys=True, separators=(",", ":"))+"\n").encode())


def one(w, spec, graph):
    with TemporaryDirectory(dir="/tmp") as name:
        folder = Path(name)
        q = dict(starts=graph["starts"], depth=spec["depth"], dir=name,
                 scope=sorted({"http://"+urlsplit(u).netloc for u in graph["nodes"]}),
                 probe=None if spec["pair"] else spec["graph"],
                 requirements=sorted(graph["targets"].values()))
        out = dict(spec, isolated=isolation()["interfaces"] == ["lo"],
                   retrieved_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        before = us()
        before_cpu = cpu()
        control = Control(spec, graph)
        out["setup_us"] = control.start-before
        stop = threading.Event()
        peaks = dict(sample_rss=0, sample_disk=0)
        monitor = threading.Thread(target=peak_sample, args=(psutil.Process(w.pid), folder, stop, peaks))
        monitor.start()
        try:
            w.stdin.write((json.dumps(q)+"\n").encode())
            w.stdin.flush()
            out.update(json.loads(getline(w, LIMITS["duration_us"]/1e6)))
            out["elapsed_us"] = us()-control.start
            out.update(peaks)
        finally:
            stop.set()
            monitor.join()
            out.update(control.finish())
            out["lab_cpu_us"] = cpu()-before_cpu
            line(OUT/"attempts.jsonl", out)
        for key, b in control.copies.items():
            (folder/key).write_bytes(b)
        objects = [p for p in folder.iterdir() if p.is_file() and len(p.name) == 64]
        out["bytes_saved"] = sum(p.stat().st_size for p in objects)
        out["scratch_end"] = storage(folder)
        start = us()
        out["reads"] = json.loads(subprocess.check_output(
            [sys.executable, "-B", "-S", "audit.py", name], input=json.dumps(out).encode(), timeout=30))
        out["audit_us"] = us()-start
        if spec["pair"]:
            for p in objects:
                target = OUT/"objects"/p.name
                if target.exists():
                    assert target.read_bytes() == p.read_bytes()
                else:
                    target.write_bytes(p.read_bytes())
        return out


def main(phase, *adapters):
    Path.home().mkdir(exist_ok=True)
    env = environment()
    if phase == "environment":
        # Imports and empty browser only. No crawl or request to the graph.
        import asyncio
        env["browser"] = asyncio.run(smoke())
        print(json.dumps(env, sort_keys=True))
        return
    fixed = json.loads((HERE/"environment.json").read_text())
    assert all(v == fixed[k] for k, v in env.items())
    assert phase in ("controls", "measure") and adapters
    graphs_by_name, _ = graphs()
    assert graphs_by_name == json.loads((HERE/"graph.json").read_text())
    series = list(schedule(graphs_by_name))
    assert series == json.loads((HERE/"series.json").read_text())
    assert LIMITS == json.loads((HERE/"limits.json").read_text())
    if phase == "measure":
        passed = {r["run"] for r in map(json.loads, (OUT/"controls.jsonl").read_text().splitlines())}
        assert all(f"{a}-{case}" in passed for a in ("A0", *adapters) for case in ("P1", "P2", "R1"))
    output = OUT/(phase+".jsonl")
    done = {json.loads(s)["run"] for s in output.read_text().splitlines()} if output.exists() else set()
    (OUT/"objects").mkdir(exist_ok=True)
    processes = {}
    with ExitStack() as stack:
        for spec in series:
            if (phase == "controls") != (spec["pair"] is None):
                continue
            adapter = spec["adapter"]
            if not (adapter in adapters if phase == "controls"
                    else any("-"+a+"-" in spec["pair"] for a in adapters)):
                continue
            if spec["run"] in done:
                continue
            if adapter not in processes:
                start = us()
                w = stack.enter_context(subprocess.Popen([sys.executable, "-B", "worker.py", adapter],
                                         stdin=subprocess.PIPE, stdout=subprocess.PIPE))
                stack.callback(w.kill)
                assert getline(w, 120).strip() == b"READY"
                processes[adapter] = w
                line(OUT/"startup.jsonl", dict(phase=phase, adapter=adapter, us=us()-start))
            print(spec["run"], flush=True)
            r = one(processes[adapter], spec, graphs_by_name[spec["graph"]])
            line(output, r)
        for w in processes.values():
            w.stdin.close()
            assert w.wait(timeout=20) == 0


if __name__ == "__main__":
    main(*sys.argv[1:])
