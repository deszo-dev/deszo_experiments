"""Build from the locked registry cache. No retrieval measurements."""

import json, os, time, psutil
from pathlib import Path

start = time.monotonic()
root = Path(os.environ["CARGO_TARGET_DIR"])
cmd = [
    "cargo",
    "build",
    "--offline",
    "--locked",
    "-j",
    "1",
    "--manifest-path",
    "rust/Cargo.toml",
]
with open(".local/build.log", "w") as log:
    p = psutil.Popen(cmd, stdout=log, stderr=log)
    peak, cpu = 0, {}
    while p.poll() is None:
        rss = 0
        for c in [p, *p.children(recursive=True)]:
            try:
                rss += c.memory_info().rss
                cpu[c.pid] = sum(c.cpu_times()[:2])
            except psutil.Error:
                pass
        peak = max(peak, rss)
        time.sleep(0.05)
if p.returncode:
    print(Path(".local/build.log").read_text()[-1000:])
    raise SystemExit(p.returncode)
data = dict(
    cmd=cmd,
    elapsed_s=round(time.monotonic() - start, 3),
    cpu_sample_s=round(sum(cpu.values()), 3),
    peak_sample_bytes=peak,
    target_bytes=sum(f.stat().st_size for f in root.rglob("*") if f.is_file()),
    exe_bytes=(root / "debug/wda-transport.exe").stat().st_size,
)
Path("build.json").write_text(json.dumps(data, indent=2) + "\n", newline="\n")
print(data)
