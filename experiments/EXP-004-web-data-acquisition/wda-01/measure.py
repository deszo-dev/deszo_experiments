"""Single-hop supervision. No stdout, cookies or raw headers enter the journal."""

from common import *
import ctypes, os, subprocess, tempfile, time, psutil, urllib.parse as u
from email.parser import BytesHeaderParser


def run(cmd, payload, deadline, cancel=None, env=None):
    start = time.monotonic()
    try:
        p = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
        )
    except FileNotFoundError:
        return b"", dict(
            stop="unavailable",
            elapsed_ms=round(1000 * (time.monotonic() - start), 2),
            cpu_ms=0,
            peak_bytes=0,
            exit=None,
            remaining=0,
        )
    p.stdin.write(dump(payload).encode())
    p.stdin.close()
    p.stdin = None
    proc = psutil.Process(p.pid)
    cpu, children, peak, stop = {}, set(), 0, None
    while p.poll() is None:
        if time.monotonic() - start > deadline or (cancel and cancel.is_set()):
            stop = "cancel" if cancel and cancel.is_set() else "timeout"
            for c in children:
                try:
                    c.kill()
                except psutil.Error:
                    pass
            p.kill()
            break
        try:
            total = 0
            current = proc.children(recursive=True) if env is not None else []
            children.update(current)
            for c in [proc, *current]:
                with c.oneshot():
                    m = c.memory_info()
                    total += m.rss
                    if c == proc:
                        peak = max(peak, getattr(m, "peak_wset", 0))
                    cpu[c.pid] = sum(c.cpu_times()[:2])
            peak = max(total, peak)
        except psutil.Error:
            pass
        time.sleep(0.02 if env is not None else 0.007)
    out = p.communicate(timeout=4)[0]
    if os.name == "nt":
        times = [ctypes.c_uint64() for _ in range(4)]
        if ctypes.windll.kernel32.GetProcessTimes(
            ctypes.c_void_p(int(p._handle)), *[ctypes.byref(t) for t in times]
        ):
            cpu[p.pid] = (times[2].value + times[3].value) / 1e7
    _, alive = psutil.wait_procs(list(children), timeout=2)
    return out, dict(
        elapsed_ms=round(1000 * (time.monotonic() - start), 2),
        cpu_ms=round(1000 * sum(cpu.values()), 3),
        peak_bytes=peak or None,
        exit=p.returncode,
        stop=stop,
        remaining=len(alive),
    )


def request(tool, url, addr, headers, limit, ms, cancel=None):
    with tempfile.TemporaryDirectory(dir=LOCAL) as tmp:
        f, h = Path(tmp) / "body", Path(tmp) / "headers"
        q = dict(
            url=url,
            ip=addr,
            headers=headers,
            limit=limit,
            ms=ms,
            file=str(f),
            allow=ALLOW,
        )
        dest = u.urlsplit(url)
        cmd = {
            "A": [sys.executable, "-B", "httpx_one.py"],
            "R": [str(RUST)],
            "B": [
                "curl.exe",
                "-q",
                "--silent",
                "--http1.1",
                "--noproxy",
                "*",
                "--max-time",
                str(ms / 1000),
                "--max-filesize",
                str(limit),
                "--resolve",
                f"{dest.hostname}:{dest.port or 443}:{addr}",
                "--dump-header",
                str(h),
                "--output",
                str(f),
                "--write-out",
                "%{response_code} %{size_download}",
            ],
        }
        for k, v in headers.items():
            cmd["B"] += ["--header", k + ": " + v]
        cmd["B"].append(url)
        out, m = run(
            cmd[tool]
            if not url.endswith("/missing")
            else [str(Path(tmp) / "absent.exe")],
            q,
            ms / 1000 + 2,
            cancel,
        )
        raw = f.read_bytes() if f.exists() else b""
        meta = {}
        if tool == "B":
            if h.exists() and h.stat().st_size:
                final = h.read_bytes().rstrip().split(b"\r\n\r\n")[-1].split(b"\r\n", 1)
                hh = BytesHeaderParser().parsebytes(final[-1])
                meta["headers"] = {
                    k.lower(): str(v) for k, v in hh.items() if k.lower() in ALLOW
                }
            if out.strip():
                status, n = out.split()
                meta.update(status=int(status) or None, read=int(float(n)))
            if m["exit"]:
                meta["error"] = {28: "timeout", 63: "limit", 18: "read"}.get(
                    m["exit"], "transport"
                )
        elif out:
            meta = json.loads(out)
        err = (
            m["stop"]
            or meta.get("error")
            or ("executor" if m["exit"] or not meta else None)
        )
        hdr = meta.get("headers", {})
        if err == "read" and (hdr.get("content-length") or raw):
            err = "incomplete"
        if meta.get("native_sha256", sha(raw)) != sha(raw):
            err = "native_hash"
        return dict(
            metrics=m,
            error=err,
            status=meta.get("status"),
            headers=hdr,
            read=meta.get("read"),
            native_sha256=meta.get("native_sha256"),
            staged=signature(raw),
            stage_disk=len(raw) + (h.stat().st_size if h.exists() else 0),
        ), raw
