"""Single blind verification pass. Inputs have URLs and case ids only."""

import http.client
import io
import ipaddress
import re
import socket
import ssl
import sys
import time
from urllib.parse import quote, urljoin, urlsplit
from urllib.robotparser import RobotFileParser

import psutil
from lxml import html

from lab import CASES, LOCAL, C, clean, dump, fp, js, now, safe_url, sha, write
from observations import POOL, allowed, criterion, source

sys.path.insert(0, str(LOCAL / "packages"))
from pypdf import PdfReader

COPIES = LOCAL / "copies"
JOURNAL = LOCAL / "downloads.jsonl"
UA = "WDA00A"
ME = psutil.Process()


def parse(body, mime, url):
    sections = []
    if mime == "application/pdf":
        pdf = PdfReader(io.BytesIO(body))
        parts = [(str(i), p.extract_text()) for i, p in enumerate(pdf.pages, 1)]
        text = "\n".join(t for k, t in parts)
        tool = "pypdf/6.21.4 extract_text"
    else:
        try:
            data = body.decode("utf-8-sig")
        except UnicodeError:
            data = body
        doc = html.fromstring(data, parser=html.HTMLParser(no_network=True, recover=True))
        text = " ".join(
            doc.xpath("//body//text()[not(ancestor::script or ancestor::style or ancestor::noscript)]")
        )
        if url == CASES["C1"]["url"]:
            parts = [
                (f"{i}.{j}", li.text_content())
                for i, ol in enumerate(doc.xpath("//ol"), 1)
                for j, li in enumerate(ol.xpath("./li"), 1)
            ]
            tool = "lxml/5.2.2 ol/li.text_content"
        else:
            parts = [("body", text)]
            tool = "lxml/5.2.2 body excluding script/style/noscript"
    view = bytearray()
    for key, s in parts:
        start = len(view)
        view.extend(s.encode())
        sections.append([key, start, len(view)])
        view.append(12)
    return text, bytes(view), sections, tool


def qualify(case, mime, text):
    rule = criterion(case)
    s = " ".join(text.casefold().replace("\xad", "").split())
    flags = [t in s for t in rule["terms"]]
    lang = rule["lang"] != "ru" or bool(re.search("[а-яё]", s))
    return dict(
        terms=flags,
        lang=lang,
        mime=rule["mime"] == mime,
        relevant=(None if rule.get("render") else bool(all(flags) and lang and rule["mime"] == mime)),
    )


def connection(host):
    addresses = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    if not addresses or any(not ipaddress.ip_address(a[4][0]).is_global for a in addresses):
        raise PermissionError("dns_scope")
    address = next((a for a in addresses if a[0] == socket.AF_INET), addresses[0])
    conn = http.client.HTTPSConnection(
        host, 443, timeout=C["fetch_timeout_s"], context=ssl.create_default_context()
    )

    # Use the checked address. Preserve the original host for TLS and HTTP.
    def connect_checked(_target, timeout, source_address):
        s = socket.socket(*address[:3])
        s.settimeout(timeout)
        try:
            s.connect(address[4])
            return s
        except Exception:
            s.close()
            raise

    conn._create_connection = connect_checked
    return conn


class Batch:
    def __init__(self):
        self.requests = self.received = 0
        self.last = {}
        self.rules = {}
        self.cache = {}

    def get(self, u, kind):
        if u in self.cache:
            return self.cache[u]
        left = min(C["fetch_bytes"], C["fetch_total"] - self.received)
        if left <= 0 or self.requests >= C["fetch_requests"] or (LOCAL / "STOP").exists():
            return {"url": u, "status": "stop"}, b"", None
        s = urlsplit(u)
        host = s.hostname
        pause = 1 - (time.monotonic() - self.last.get(host, 0))
        if pause > 0:
            time.sleep(pause)
        self.requests += 1
        item = dict(
            kind=kind,
            operation_id=f"get-{self.requests:02d}",
            url=u,
            started=now(),
            http=None,
            status="failed",
            mime=None,
            bytes=0,
        )
        conn = None
        data = bytearray()
        dest = None
        t = time.monotonic()
        cpu = time.process_time()
        try:
            conn = connection(host)
            path = quote(s.path, safe="/%+:!$&'()*,-._~=")
            conn.request(
                "GET",
                path,
                headers={
                    "User-Agent": UA + "/0.1 public document verification",
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                },
            )
            r = conn.getresponse()
            item.update(http=r.status, mime=r.headers.get_content_type())
            if r.status in (301, 302, 303, 307, 308):
                dest = clean(urljoin(u, r.getheader("location") or ""))
                item.update(status="redirect", target_sha256=sha(dest) if dest else None)
            elif r.status != 200:
                item["status"] = "denied" if r.status in (401, 403, 429) else "http_error"
            elif r.getheader("Content-Encoding", "identity").lower() != "identity":
                item["status"] = "unsupported_encoding"
            elif r.length is not None and r.length > left:
                item["status"] = "too_large"
            else:
                size = r.length
                while len(data) < left:
                    if time.monotonic() - t >= C["fetch_timeout_s"]:
                        raise TimeoutError()
                    chunk = r.read(min(65536, left - len(data)))
                    if not chunk:
                        break
                    data.extend(chunk)
                if size is not None and len(data) != size or len(data) == left and size is None:
                    item["status"] = "incomplete"
                else:
                    item.update(status="ok", sha256=sha(bytes(data)))
        except Exception as ex:
            item["status"] = type(ex).__name__
        finally:
            if conn:
                conn.close()
            self.last[host] = time.monotonic()
        self.received += len(data)
        item.update(
            bytes=len(data),
            elapsed=round(time.monotonic() - t, 4),
            cpu_s=round(time.process_time() - cpu, 4),
            ended=now(),
        )
        with JOURNAL.open("ab") as f:
            f.write((dump(item) + "\n").encode())
        self.cache[u] = (item, bytes(data), dest)
        return self.cache[u]

    def robots(self, u, domains):
        host = urlsplit(u).hostname
        if host not in self.rules:
            addr = "https://" + host + "/robots.txt"
            trace = []
            policy = None
            for i in range(C["redirects"] + 1):
                if not safe_url(addr, domains):
                    break
                rec, body, dest = self.get(addr, "robots")
                trace.append(rec.get("operation_id"))
                if rec["status"] == "redirect" and dest:
                    addr = dest
                    continue
                if rec.get("http") in (404, 410):
                    policy = True
                elif rec["status"] == "ok":
                    policy = RobotFileParser()
                    policy.parse(body.decode("utf-8-sig", "replace").splitlines())
                break
            self.rules[host] = (policy, trace)
        p, trace = self.rules[host]
        if p is None:
            return "robots_unavailable", trace
        if p is True:
            return "ok", trace
        if not p.can_fetch(UA, u):
            return "robots_denied", trace
        if (p.crawl_delay(UA) or 0) > 1 or p.request_rate(UA):
            return "robots_rate", trace
        return "ok", trace

    def check(self, u, cases):
        domains = sorted({h for c in cases if allowed(c, u) for h in criterion(c)["hosts"]})
        rec = dict(
            kind="document",
            source_id=source(u),
            url=u,
            final=None,
            trace=[],
            view=None,
            verdicts={},
            sha256=None,
            bytes=None,
            mime=None,
            http=None,
            started=now(),
        )
        current = u
        for i in range(C["redirects"] + 1):
            if not safe_url(current, domains):
                return dict(rec, status="blocked_redirect", outside=True)
            policy, trace = self.robots(current, domains)
            rec["trace"].extend(trace)
            if policy != "ok":
                return dict(rec, status=policy)
            get, body, dest = self.get(current, "fetch")
            if get.get("operation_id"):
                rec["trace"].append(get["operation_id"])
            rec.update(http=get.get("http"), mime=get.get("mime"))
            if get["status"] != "redirect":
                break
            if not dest or not safe_url(dest, domains):
                return dict(rec, status="blocked_redirect", outside=True)
            current = dest
        else:
            return dict(rec, status="redirect_limit")
        rec["final"] = current
        if get["status"] != "ok":
            return dict(rec, status=get["status"])
        rec.update(bytes=len(body), sha256=sha(body))
        if rec["mime"] not in ("application/pdf", "text/html"):
            return dict(rec, status="mime")
        if rec["mime"] == "application/pdf" and b"%PDF-" not in body[:1024]:
            return dict(rec, status="invalid_pdf")
        digest = rec["sha256"]
        (COPIES / (digest + ".bin")).write_bytes(body)
        t = time.monotonic()
        cpu = time.process_time()
        try:
            text, view, blocks, tool = parse(body, rec["mime"], current)
            if not text.strip() or not view:
                return dict(rec, status="empty_text")
            (COPIES / (digest + ".txt")).write_bytes(view)
            rec.update(status="ok", view=dict(**fp(view.decode()), producer=tool, blocks=blocks))
            for c in cases:
                if allowed(c, current):
                    rec["verdicts"][c] = qualify(c, rec["mime"], text)
        except Exception as e:
            rec.update(status="parse_" + type(e).__name__)
        rec.update(parse_s=round(time.monotonic() - t, 4), parse_cpu_s=round(time.process_time() - cpu, 4))
        return rec


def run():
    work = js(POOL)
    assert all(sorted(row) == ["cases", "url"] for row in work)
    COPIES.mkdir(exist_ok=False)
    JOURNAL.touch(exist_ok=False)
    b = Batch()
    start = time.monotonic()
    for job in work:
        row = b.check(job["url"], job["cases"])
        row.update(ended=now(), trace=list(dict.fromkeys(k for k in row["trace"] if k)))
        with JOURNAL.open("ab") as f:
            f.write((dump(row) + "\n").encode())
        print(row["source_id"], row["status"], row["http"], row["bytes"], flush=True)
    mem = ME.memory_info()
    write(
        LOCAL / "batch.json",
        dump(
            dict(
                kind="batch",
                elapsed=round(time.monotonic() - start, 3),
                get_count=b.requests,
                bytes=b.received,
                peak_rss=getattr(mem, "peak_wset", None),
                disk=sum(f.stat().st_size for f in COPIES.iterdir()),
            )
        ),
    )


if __name__ == "__main__":
    if sys.argv[1:] == ["--live"]:
        run()
