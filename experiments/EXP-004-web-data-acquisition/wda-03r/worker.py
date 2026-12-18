"""Controlled parser. Only bytes and the source descriptor from the controller."""

import sys

sys.stdin.buffer.readline()  # Assigned to the Job first
import base64
import json
import os
import site
import socket
import subprocess
import time
import traceback
from local import OLD, check, encode, sha, Path, ROOT

attempts = []
blocked = []
events = []


def audit(event, args):
    if event in (
        "socket.connect",
        "socket.sendto",
        "socket.getaddrinfo",
        "socket.bind",
        "socket.gethostbyname",
        "socket.gethostbyaddr",
    ):
        if event == "socket.bind" and args[1][:2] == ("::1", 0):
            blocked.append("denied_bind_ipv6_loopback_port_0")
        else:
            attempts.append(event)
        raise PermissionError("network_disabled")
    if event == "open" and isinstance(args[0], (str, bytes)):
        name = Path(os.fsdecode(args[0])).resolve()
        if name.is_relative_to(ROOT.parent) and not (
            name.is_relative_to(ROOT / ".venv") or name.is_relative_to(ROOT / ".temp")
        ):
            if name.is_relative_to(OLD):
                allowed = {
                    "common.py",
                    "handoff.py",
                    "web_adapter.py",
                    "pdf_adapter.py",
                }
            else:
                allowed = {"project.py", "local.py"}
            if name.name not in allowed or name.parent not in (OLD, ROOT):
                raise PermissionError("isolated_parser")
            events.append(name.name)


sys.addaudithook(audit)
for directory in os.environ["WDA_SITES"].split(os.pathsep):
    site.addsitedir(directory)
sys.prefix = os.environ["WDA_PREFIX"]
sys.path.append(str(OLD))
from project import representation
from pdf_adapter import plumber, validate
from web_adapter import decode, lxml_dom, project

child = None


def native(s):
    global child
    if child is None:
        child = subprocess.Popen(
            [".temp/target/release/wda-native.exe"], stdin=-1, stdout=-1
        )
    child.stdin.write(encode(s) + b"\n")
    child.stdin.flush()
    raw = child.stdout.readline()
    check(raw, "native_failure")
    return json.loads(raw)


def parse(m, data, engine, variant):
    check(len(data) == m["bytes"] and sha(data) == m["sha256"], "original_hash")
    settings = dict(adapter="wda-03r/1", variant=variant, network=False, scripts=False)
    pages = []
    losses = []
    if engine in ("lxml", "rust"):
        s, encoding = decode(data)
        raw = native(s) if engine == "rust" else lxml_dom(s)
        blocks, meta = project(raw["tree"], m["source"]["final"] or m["source"]["url"])
        settings.update(encoding, **meta)
    else:
        pages = validate(data)
        raw, blocks, losses = plumber(data, pages, engine)
        settings.update(
            keep_blank_chars=True,
            ocr=engine if engine in ("all", "select") else False,
            languages="rus+eng" if engine in ("all", "select") else None,
            table="lines",
            min_alnum=12,
        )
    tool = {"lxml": "lxml/6.2.1", "rust": "scraper/0.24.0"}.get(
        engine, "pdfplumber/0.11.11" + ("+Tesseract/5.5.4" if engine != "plain" else "")
    )
    return dict(
        raw=raw, record=representation(m, tool, settings, blocks, losses, pages)
    )


def probe(test):
    if test == "network":
        html = (
            '<script src="http://127.0.0.1:9/test"></script><a href="/entry">Test</a>'
        )
        for tree in (native(html)["tree"], lxml_dom(html)["tree"]):
            blocks, _ = project(tree, "http://127.0.0.1:9/")
            check(len(blocks) == 1 and not attempts, "static")
        try:
            socket.create_connection(("127.0.0.1", 9), timeout=0.05)
        except PermissionError:
            return "network_denied"
    if test == "memory":
        try:
            buf = bytearray(160 * 1024**2)
            del buf
        except MemoryError:
            return "memory_denied"
    if test == "disk":
        Path(os.environ["TEMP"], "probe").write_bytes(bytes(256 * 1024))
    if test == "hang":
        subprocess.Popen([sys.executable, "-S", "-c", "import time; time.sleep(20)"])
    time.sleep(20)


for line in sys.stdin.buffer:
    attempts.clear()
    blocked.clear()
    req = json.loads(line)
    try:
        if "probe" in req:
            obj = dict(probe=probe(req["probe"]))
        else:
            obj = parse(
                req["meta"],
                base64.b64decode(req["data"], validate=True),
                req["engine"],
                req["variant"],
            )
    except Exception as exc:
        traceback.print_exc(file=sys.stderr)
        obj = dict(error=type(exc).__name__ + ":" + str(exc)[:160])
    sys.stdout.buffer.write(
        encode(
            dict(
                obj, network=attempts, denied_local=blocked, modules=sorted(set(events))
            )
        )
        + b"\n"
    )
    sys.stdout.buffer.flush()
if child:
    child.stdin.close()
    child.wait(timeout=3)
