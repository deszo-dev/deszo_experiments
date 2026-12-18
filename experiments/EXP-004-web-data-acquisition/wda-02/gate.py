"""Loopback gateway. Only the controller has the other end of the HTTP origin socket."""
from http.server import BaseHTTPRequestHandler, HTTPServer
from http.client import HTTPConnection
from urllib.parse import urljoin, urlsplit
import json
import socket
import subprocess
import sys
import threading
import time
from fixtures import LIMITS as L, UA, HERE, digest

sys.path.insert(0, str(HERE.parent / "wda-01"))
from robots_policy import decide, MAX_BYTES


def us():
    return time.monotonic_ns() // 1000


def denial(nodes, url, method, stopped, hops, count, docs, wire, now, deadline, *, kind):
    if stopped:
        return "stopped"
    if method != "GET":
        return "method"
    p = urlsplit(url)
    if (url not in nodes or p.scheme != "http" or p.hostname != "127.0.0.1"
            or p.netloc != f"127.0.0.1:{p.port}" or p.query or p.fragment):
        return "scope"
    if now >= deadline:
        return "deadline"
    if hops > L["redirects"]:
        return "redirect_limit"
    if count >= L["gets"]:
        return "get_limit"
    if kind in ("document", "attachment") and docs >= L["documents"]:
        return "document_limit"
    # Immutable local origin announces exact sizes. Only identity bodies are in scope.
    n = nodes[url]["bytes"]
    if n > min(L["wire"], L["decoded"], MAX_BYTES if kind == "robots" else L["wire"]):
        return "body_limit"
    if n + wire > L["total"]:
        return "total_limit"


class Gateway(BaseHTTPRequestHandler):
    def do_GET(self):
        gate = self.server.control
        addr = "http://" + self.headers.get("Host", "") + self.path
        with gate.lock:
            try:
                if self.headers.get_all("Host") != [f"127.0.0.1:{self.server.server_port}"]:
                    addr = "http://invalid.invalid/"
                code, mime, data, key, location = gate.handle(addr, self.command)
                self.send_response_only(code)
                self.send_header("X-Step", key)
                self.send_header("Content-Type", mime)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                if location:
                    self.send_header("Location", location)
                if mime == "application/pdf" and data.startswith(b"%PDF-"):
                    self.send_header("Content-Disposition", 'attachment; filename="sample.pdf"')
                if gate.stopped:
                    self.send_header("X-Stop", "1")
                self.end_headers()
                self.wfile.write(data)
            except Exception as e:
                gate.errors.append(repr(e))
                raise

    do_POST = do_CONNECT = do_HEAD = do_PUT = do_GET

    def log_message(self, *args):
        pass


class Control:
    def __init__(self, spec, graph):
        self.run, self.graph = "v021."+spec["run"], graph
        self.nodes = graph["nodes"]
        self.cache, self.last, self.pending = {}, {}, {}
        self.log, self.errors, self.servers = [], [], []
        self.lock = threading.Lock()
        self.count = self.wire = self.docs = 0
        self.stopped = self.reason = None
        self.copies = {}
        self.probe = spec["graph"] == "P1"
        self.seen = set()
        a, b = socket.socketpair()
        self.origin = subprocess.Popen([sys.executable, "-B", "-S", "origin.py",
                                       spec["graph"], str(b.fileno())],
                                       pass_fds=(b.fileno(),), stdout=subprocess.PIPE)
        b.close()
        a.settimeout(8)
        self.conn = HTTPConnection("127.0.0.1")
        self.conn.sock = a
        assert self.origin.stdout.readline() == b"ready\n"
        for port in sorted({urlsplit(u).port for u in self.nodes}):
            server = HTTPServer(("127.0.0.1", port), Gateway)
            server.control = self
            t = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
            t.start()
            self.servers.append((server, t))
        self.start = us()
        self.deadline = self.start + L["duration_us"]

    def stop(self, reason):
        if not self.stopped:
            self.stopped, self.reason = us(), reason

    def reason_for(self, url, method, hops, kind):
        return denial(self.nodes, url, method, self.stopped, hops, self.count, self.docs,
                      self.wire, us(), self.deadline, kind=kind)

    def entry(self, url, method, kind, via):
        return dict(operation_id=f"{self.run}.{len(self.log)+1}", endpoint=url, method=method,
                    kind=kind, via=via, entered_us=us())

    def reject(self, event, reason):
        event.update(decision="deny", reason=reason, decided_us=us())
        self.log.append(event)
        if reason.endswith("_limit") or reason == "deadline":
            self.stop(reason)
        return 403, "text/plain", b"Origin request denied", event["operation_id"], None

    def dispatch(self, event, hops, interval):
        u = event["endpoint"]
        p = urlsplit(u)
        start = us()
        delay = self.last.get(p.netloc, 0) + interval - start
        if delay > 0:
            time.sleep(delay/1e6)
        event.update(wait_us=us()-start, interval_us=interval)
        reason = self.reason_for(u, event["method"], hops, event["kind"])
        if reason:
            return self.reject(event, reason)
        if u in self.seen:
            return self.reject(event, "repeat")
        event.update(decision="allow", decided_us=us())
        self.log.append(event)
        self.seen.add(u)
        self.docs += int(event["kind"] in ("document", "attachment"))
        self.count += 1
        key = event["operation_id"]
        assert self.conn.sock is not None
        event["sent_us"] = self.last[p.netloc] = us()
        self.conn.request("GET", p.path, headers={"Host": p.netloc, "X-Operation": key, "User-Agent": UA})
        res = self.conn.getresponse()
        spec = self.nodes[u]
        if (res.getheader("Content-Encoding") or res.getheader("Transfer-Encoding") or
                res.length != spec["bytes"] or res.status != spec["status"]):
            raise ValueError("unexpected framing or status")
        data = res.read(spec["bytes"])
        if digest(data) != spec["sha256"]:
            raise ValueError("origin drift")
        self.wire += len(data)
        mime, location = res.getheader("Content-Type"), res.getheader("Location")
        event.update(done_us=us(), status=res.status, mime=mime, bytes=len(data),
                     sha256=digest(data), location=location)
        if event["kind"] == "resource":
            self.copies[digest(data)] = data
        if u == self.graph["stop"]:
            self.stop("cancel")
        elif res.status == 429 and event["kind"] != "robots":
            self.stop("http_429")
        return res.status, mime, data, key, location

    def handle(self, url, method="GET", via=None, hops=0):
        via, hops = self.pending.pop(url, (via, hops))
        kind = ("redirect" if via else "resource" if url.endswith(".js") else
                "attachment" if url.endswith((".pdf", "/download")) else "document")
        if url.endswith("/robots.txt"):
            return self.reject(self.entry(url, method, kind, via), "controller_only")
        reason = self.reason_for(url, method, hops, kind)
        if reason:
            return self.reject(self.entry(url, method, kind, via), reason)
        rules = urljoin(url, "/robots.txt")
        cached = rules in self.cache
        if not cached:
            self.cache[rules] = self.dispatch(self.entry(rules, "GET", "robots", None), 0, L["gap_us"])
        status, mime, data, op, _ = self.cache[rules]
        event = self.entry(url, method, kind, via)
        decision = decide(url, UA, status, mime, data, complete=True)
        event.update(policy=op, cached=cached, robots=decision)
        if decision != "ok":
            return self.reject(event, decision)
        interval = 1_000_000 if b"Crawl-delay: 1\n" in data else L["gap_us"]
        response = self.dispatch(event, hops, interval)
        code, _, _, key, dest = response
        if code in (301, 302, 303, 307, 308):
            nxt = urljoin(url, dest)
            if self.probe:  # Real browser download redirect returns to the same gate.
                self.pending[nxt] = (key, hops+1)
            else:
                return self.handle(nxt, "GET", key, hops+1)
        return response

    def finish(self):
        with self.lock:
            self.stop("exhausted")
        time.sleep(L["quiet_us"]/1e6)
        end = us()
        for server, thread in self.servers:
            server.shutdown()
            server.server_close()
            thread.join()
        self.conn.close()
        raw, _ = self.origin.communicate(timeout=10)
        assert self.origin.returncode == 0 and not self.errors, self.errors
        return dict(gate=self.log, origin=[json.loads(s) for s in raw.splitlines()],
                    started_us=self.start, stopped_us=self.stopped, stop=self.reason,
                    checked_us=end, documents=self.docs, gets=self.count, traffic=self.wire)
