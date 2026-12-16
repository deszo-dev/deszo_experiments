"""One bounded process per series. The controller attaches the Job before sending input."""

import os
import sys

sys.stdin.buffer.readline()  # no candidate runs until assigned
import json
import site
import socket
import subprocess
import time
import traceback

from common import ROOT, Path, check, encode, load, seal

attempts = []
local_denials = []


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
            local_denials.append("denied_bind_ipv6_loopback_port_0")
            raise PermissionError("network_disabled")
        print("DENIED", event, file=sys.stderr, flush=True)
        traceback.print_stack(limit=14, file=sys.stderr)
        attempts.append(event)
        raise PermissionError("network_disabled")


sys.addaudithook(audit)


def reply(obj):
    sys.stdout.buffer.write(encode(obj) + b"\n")
    sys.stdout.buffer.flush()


# Add only this series' dependencies. The optional d environment reuses host torch.
for directory in os.environ["WDA_SITES"].split(os.pathsep):
    site.addsitedir(directory)
sys.prefix = os.environ["WDA_PREFIX"]
from handoff import publish
from pdf_adapter import pdfium, plumber, validate
from web_adapter import decode, lxml_dom, project

child = None


def native(s, with_pdf=False):
    global child
    if child is None:
        args = [".temp/target/release/wda-native.exe"]
        if with_pdf:
            args.append(str(ROOT / ".venv/Lib/site-packages/pypdfium2_raw/pdfium.dll"))
        child = subprocess.Popen(args, stdin=-1, stdout=-1)
    child.stdin.write(encode(s) + b"\n")
    child.stdin.flush()
    raw = child.stdout.readline()
    if not raw:
        raise ValueError("native_failure")
    return json.loads(raw)


def parse(m, engine, variant=0):
    p = ROOT / m["ref"]
    data = p.read_bytes()
    check(seal(data) == {k: m[k] for k in ("bytes", "sha256")}, "source_bytes")
    pages = []
    losses = []
    settings = dict(variant=variant, network=False, scripts=False, adapter="0.1.0")
    if engine in ("lxml", "rust", "crawl"):
        s, encoding = decode(data)
        if engine == "crawl":
            from optional import crawl

            raw, dom = crawl(s, m["source"]["url"])
            losses += ["cleaned_dom"]
        else:
            raw = lxml_dom(s) if engine == "lxml" else native(s)
            dom = raw["tree"]
        blocks, meta = project(dom, m["source"]["url"])
        settings.update(encoding, **meta)
    else:
        pages = validate(data)
        if engine == "pdfium":
            raw = native(str(p), True)
            blocks, losses = pdfium(raw, pages)
        elif engine == "docling":
            from optional import docling

            raw, blocks, losses = docling(data, pages)
            settings.update(ocr=False, table="fast", layout="heron")
        else:
            raw, blocks, losses = plumber(data, pages, engine)
            settings.update(
                keep_blank_chars=True,
                ocr=engine if engine in ("all", "select") else False,
                languages="rus+eng" if engine in ("all", "select") else None,
                table="lines",
                min_alnum=12,
            )
    tool = {
        "lxml": "lxml/6.2.1",
        "rust": "scraper/0.24.0",
        "pdfium": "pdfium-render/0.8.37+8149",
        "docling": "docling/2.159.1",
        "crawl": "Crawl4AI/0.9.6",
    }.get(
        engine, "pdfplumber/0.11.11" + ("+Tesseract/5.5.4" if engine != "plain" else "")
    )
    return dict(raw=raw, record=publish(m, tool, settings, blocks, losses, pages))


def control(kind):
    if kind == "hang":
        proc = subprocess.Popen(
            [sys.executable, "-S", "-c", "import time;time.sleep(60)"]
        )
        Path(os.environ["TEMP"], "child").write_text(str(proc.pid))
        time.sleep(60)
    if kind == "disk":
        Path(os.environ["TEMP"], "disk").write_bytes(bytes(256 * 1024))
        time.sleep(60)
    if kind == "memory":
        try:
            buf = bytearray(160 * 1024 * 1024)
            del buf
        except MemoryError:
            return "memory_denied"
        return "memory_allowed"
    if kind == "network":
        marker = "http://127.0.0.1:9/blocked"
        s = f'<body><img src="{marker}"><a href="{marker}">контроль</a><script src="{marker}"></script></body>'
        for tree in (lxml_dom(s)["tree"], native(s)["tree"]):
            blocks, _ = project(tree, marker)
            check(
                len(blocks) == 1 and blocks[0]["target"] == marker and not attempts,
                "link",
            )
        try:
            socket.create_connection(("127.0.0.1", 9), timeout=0.05)
        except PermissionError:
            return "network_denied"
        return "unexpected_network"


manifest = load("manifest.json")
for line in sys.stdin.buffer:
    attempts.clear()
    local_denials.clear()
    req = json.loads(line)
    try:
        if "probe" in req:
            obj = dict(probe=control(req["probe"]))
        else:
            obj = parse(manifest[req["id"]], req["engine"], req.get("variant", 0))
    except Exception as exc:
        traceback.print_exc(file=sys.stderr)
        obj = dict(error=type(exc).__name__ + ":" + str(exc)[:240])
    reply(dict(obj, network=attempts, denied_local=local_denials))
if child:
    child.stdin.close()
    child.wait(timeout=3)
