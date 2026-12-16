"""Collect exact local versions and hashes before the initial protocol commit."""

from common import *
import os, ssl, platform, subprocess, shutil
from importlib.metadata import version


def run_text(*cmd):
    return subprocess.check_output(cmd).decode("utf8").strip()


def capture():
    cargo = ["--offline", "--locked", "--manifest-path", "rust/Cargo.toml"]
    tree = run_text("cargo", "tree", *cargo, "-e", "features", "-i", "reqwest")
    root = Path(os.environ["LOCALAPPDATA"]) / "ms-playwright"
    bins = {
        "curl": Path(shutil.which("curl.exe")),
        "rust": RUST,
        "python": Path(sys.executable),
        "chromium": root / "chromium-1259/chrome-win64/chrome.exe",
        "shell": root
        / "chromium_headless_shell-1259/chrome-headless-shell-win64/chrome-headless-shell.exe",
    }
    env = dict(
        at=utc(),
        os=platform.platform(),
        python=sys.version,
        ssl=ssl.OPENSSL_VERSION,
        curl=run_text("curl.exe", "-V").splitlines(),
        rustc=run_text("rustc", "-Vv").splitlines(),
        cargo=run_text("cargo", "-V"),
        rust_features=tree.replace(str(BASE), "wda-01").splitlines(),
        libraries={
            k: version(k)
            for k in [
                "httpx",
                "httpcore",
                "h11",
                "certifi",
                "psutil",
                "lxml",
                "pypdf",
                "reportlab",
                "Pillow",
                "charset-normalizer",
            ]
        },
        binaries={k: info(p) for k, p in bins.items()},
        profile=HEAD,
        allow=ALLOW,
        browser=run_text("uv", "pip", "freeze", "--python", str(BROWSER)).splitlines(),
        engine="Chromium 160.0.8195.19 (1259)",
        schannel="10.0.26100.1",
    )
    assert not any("@" in p for p in env["browser"])
    save("environment.json", env)
    paths = [
        *BASE.glob("*.py"),
        *BASE.glob("*.jsonl"),
        *FIX.glob("*"),
        BASE / "oracle.json",
        BASE / "environment.json",
        BASE / "rust/Cargo.toml",
        BASE / "rust/Cargo.lock",
        BASE / "rust/src/main.rs",
        BASE / "PROTOCOL.md",
    ]
    save(
        "freeze.json",
        {p.relative_to(BASE).as_posix(): info(p)["sha256"] for p in paths},
    )


if __name__ == "__main__":
    capture()
