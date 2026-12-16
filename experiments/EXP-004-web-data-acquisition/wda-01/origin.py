"""Loopback only. Server decisions depend on paths and request state, never on client name."""

import threading, time, contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from common import *

REDIRECTS = {
    "/redirect": "/middle",
    "/middle": "/alias",
    "/cycle": "/back",
    "/back": "/cycle",
    "/outside": "/forbidden",
    "/deep": "/d2",
    "/d2": "/d3",
    "/d3": "/forbidden",
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        s = self.server
        p = self.path
        event = dict(
            path=p if p in s.paths else "/unexpected",
            method=self.command,
            at=utc(),
            request={
                k.lower(): self.headers.get(k)
                for k in self.headers
                if k.lower() in s.keys
            },
            sent=signature(b""),
        )
        s.events.append(event)
        s.busy += 1
        try:
            self.serve(s, p, event)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            event["disconnect"] = True
        finally:
            s.busy -= 1

    def serve(self, s, p, event):
        status, h, key = 200, {}, "table.dat"
        if p in REDIRECTS:
            status, key = (307 if p == "/middle" else 302), None
            h["Location"] = REDIRECTS[p]
        elif p == "/version":
            s.visit += 1
            cond = (
                self.headers.get("If-None-Match") == '"v1"'
                and self.headers.get("If-Modified-Since") == LM
            )
            if s.visit == 2 and cond:
                status, key = 304, None
            if s.visit >= 3:
                key = "update.dat"
            h.update(
                {
                    "ETag": '"v1"' if s.visit <= 2 else '"v2"',
                    "Last-Modified": LM
                    if s.visit <= 2
                    else "Mon, 02 Nov 2026 09:00:00 GMT",
                }
            )
        elif p == "/orphan":
            status, key = 304, None
            h.update({"ETag": '"v1"', "Last-Modified": LM})
        elif p in ("/pdf", "/download"):
            key = "sample.pdf"
            if p == "/download":
                h["Content-Disposition"] = 'attachment; filename="sample.pdf"'
        elif p == "/legacy":
            key = "legacy.dat"
        elif p in ("/gzip", "/expand"):
            h["Content-Encoding"] = "gzip"
            key = "table.gz" if p == "/gzip" else "large.gz"
        elif p == "/oversize":
            key = "large.dat"
        elif p in ("/root", "/row.js"):
            key = "root.dat" if p == "/root" else "row.dat"
        elif p in ("/stub", "/fake"):
            key = "stub.dat"
        elif p in ("/s403", "/s404", "/s429", "/s503"):
            key, status = "stub.dat", int(p[2:])
            if status == 429:
                h["Retry-After"] = "30"
        elif p not in ("/alias", "/chunked", "/timeout", "/broken", "/cancel"):
            status, key = 403, None
        body = s.data[key] if key else b""
        if key:
            h["Content-Type"] = (
                "application/pdf"
                if key == "sample.pdf" or p == "/fake"
                else "application/javascript"
                if p == "/row.js"
                else "text/html; charset="
                + ("windows-1251" if key == "legacy.dat" else "utf-8")
            )
        if p == "/chunked":
            h["Transfer-Encoding"] = "chunked"
        elif status != 304:
            h["Content-Length"] = str(len(body))
        h["Connection"] = "close"
        event.update(status=status, headers=h, planned=signature(body))
        if p == "/timeout":
            time.sleep(1.25)
            self.close_connection = True
            event["withheld"] = True
            return
        self.send_response(status)
        for k, v in h.items():
            self.send_header(k, v)
        self.end_headers()
        if p == "/chunked":
            for part in (body[:13], body[13:99], body[99:]):
                self.wfile.write(b"%x\r\n" % len(part) + part + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
        else:
            if p in ("/broken", "/cancel"):
                body = body[:111]
            self.wfile.write(body)
        self.wfile.flush()
        event["sent"] = signature(body)
        if p == "/cancel":
            s.cancel.set()
            time.sleep(0.55)
        self.close_connection = True


@contextlib.contextmanager
def origin():
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as s:
        s.data = {f.name: f.read_bytes() for f in FIX.iterdir()}
        s.events = []
        s.visit = s.busy = 0
        s.cancel = threading.Event()
        s.paths = {p for c in rows("cases.jsonl") for p in c["steps"]} | {
            "/forbidden",
            "/root",
            "/row.js",
            "/download",
        }
        s.keys = {k.lower() for k in HEAD} | {"if-none-match", "if-modified-since"}
        s.url = "http://127.0.0.1:" + str(s.server_port)
        worker = threading.Thread(
            target=s.serve_forever, kwargs={"poll_interval": 0.03}
        )
        worker.start()
        try:
            yield s
        finally:
            s.shutdown()
            worker.join()
            drain(s)


def drain(s):
    for _ in range(250):
        if not s.busy:
            return
        time.sleep(0.01)
    raise RuntimeError("background request")
