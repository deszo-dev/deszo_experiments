"""Offline Windows launch check. Starts only locally owned, temporary HTTP processes."""
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from tga_paths import data_directory


def request(port: int, path: str) -> str:
    http = HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        http.request("GET", path)
        response = http.getresponse()
        if response.status != 200:
            raise RuntimeError(f"{path} -> HTTP {response.status}")
        return response.read().decode()
    finally:
        http.close()


def run(mode: str, working_dir: Path) -> None:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = dict(os.environ, TG_NO_BROWSER="1", TG_EXPORTER_PORT=str(port))
    command = [env["COMSPEC"], "/d", "/c", "call", str(ROOT / "start.bat"), mode]
    process = subprocess.Popen(command, cwd=working_dir, env=env, creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        deadline = time.monotonic() + 30
        while process.poll() is None and time.monotonic() < deadline:
            try:
                page = request(port, "/")
                break
            except OSError:
                time.sleep(0.15)
        else:
            raise RuntimeError(f"Launch failed for {mode}, return code {process.poll()}")
        if "EXP-005" not in page:
            raise RuntimeError("Unexpected application")
        state = json.loads(request(port, "/api/state"))
        if mode == "tdl":
            if not state.get("tdl_available") or state["auth_stage"] != "idle":
                raise RuntimeError("tdl startup check failed")
            exists = (data_directory() / "sessions/browser/browser-ui").is_file()
            if state["has_local_session"] != exists or request(port, "/tools/telegram-export") != page:
                raise RuntimeError("Unexpected storage or route")
            files = ("tdl_app.js", "tdl_styles.css")
        else:
            if state["auth_stage"] not in ("credentials", "phone"):
                raise RuntimeError("Telethon startup check failed")
            files = ("app.js", "styles.css")
        for name in files:
            if name not in page or not request(port, "/static/" + name):
                raise RuntimeError(f"Missing asset {name}")
        print(f"{mode}: HTTP, static files and unauthenticated state OK")
    finally:
        if process.poll() is None:
            # Stop just this launcher's process tree, never other exporters on the machine.
            subprocess.run(["taskkill.exe", "/PID", str(process.pid), "/T", "/F"],
                           stdout=subprocess.DEVNULL, check=True)
        process.wait(timeout=10)


if __name__ == "__main__":
    if not (ROOT / ".venv/Scripts/python.exe").is_file():
        raise SystemExit("Prepare the experiment's virtual environment first.")
    subprocess.run([sys.executable, "-E", "-s", ROOT / "scripts/setup_tdl.py", "--offline"], check=True)
    with tempfile.TemporaryDirectory(prefix="exp005-") as tmp:
        for mode in ("tdl", "telethon"):
            run(mode, Path(tmp))
