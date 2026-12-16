"""Commands: local, render, access, public. One immutable output directory per campaign."""

from common import *
from measure import run, request
from vault import Vault, decode, inspect_body, kind
from origin import origin, drain
from tests import tests
from prepare import inputs
import ipaddress, os, socket, subprocess, tempfile, time, shutil, urllib.parse as u
from urllib.robotparser import RobotFileParser

OUT = BASE / "results"
ORACLE = read("oracle.json")["fixtures"]
INPUTS = rows("inputs.jsonl")
URLS = {r["url"] for r in INPUTS}
ROBOTS = sorted({"https://" + u.urlsplit(v).hostname + "/robots.txt" for v in URLS})


def now():
    return time.monotonic()


class Campaign:
    def __init__(self, folder, phase):
        self.phase = phase
        self.folder = folder
        self.vault = Vault(folder / "objects")
        self.receipts = []
        self.reopens = []
        self.baseline = {}
        self.start = now()
        self.cpu = time.process_time()
        self.bytes = self.calls = 0
        self.last = {}
        self.stop_hosts = set()
        self.allowed = set()
        self.server = None
        self.local = phase in ("local", "render")
        self.window = {"local": 700, "render": 120, "access": 210, "public": 650}[phase]
        self.max_calls = {"local": 240, "render": 4, "access": 8, "public": 80}[phase]
        self.total_cap = {"local": 16, "render": 1, "access": 4, "public": 128}[
            phase
        ] * MiB
        self.limit = (
            CAP if self.local else (512 * 1024 if phase == "access" else 12 * MiB)
        )
        self.decoded = CAP if self.local else (MiB if phase == "access" else 16 * MiB)

    def permit(self, url):
        p = u.urlsplit(url)
        if self.local:
            if url not in self.allowed:
                return "boundary", None
            return None, "127.0.0.1"
        if (
            url not in self.allowed
            or p.scheme != "https"
            or p.netloc != p.hostname
            or p.query
            or p.fragment
        ):
            return "boundary", None
        if p.hostname in self.stop_hosts:
            return "host_stop", None
        wait = 1.05 - (now() - self.last.get(p.hostname, -10))
        if wait > 0:
            time.sleep(wait)
        try:
            addrs = socket.getaddrinfo(p.hostname, 443, type=socket.SOCK_STREAM)
        except OSError:
            return "dns", None
        if not addrs or any(not ipaddress.ip_address(a[4][0]).is_global for a in addrs):
            return "dns_scope", None
        ip = next((a[4][0] for a in addrs if a[0] == socket.AF_INET), None)
        return (None, ip) if ip else ("ipv4_unavailable", None)

    def operate(self, c, tool, group, url):
        t = now()
        rid = group + "-" + tool
        op = rid + "-" + c["case_id"]
        row = dict(
            case_id=c["case_id"],
            run_id=rid,
            operation_id=op,
            tool=tool,
            at=utc(),
            url=url,
            expected=c["expected"],
            allowed=url in self.allowed,
            profile="gzip" if c.get("gzip") else "identity",
            basis="synthetic"
            if self.local
            else ("policy_only" if self.phase == "access" else "access.jsonl"),
            hops=[],
            final=url,
            actual=None,
            version=None,
        )
        self.receipts.append(row)
        start = len(self.server.events) if self.local else 0
        prev = self.baseline.get((rid, url)) if c.get("conditional") else None
        head = dict(HEAD)
        if c.get("gzip"):
            head["Accept-Encoding"] = "gzip"
        if c.get("conditional"):
            head.update({"If-None-Match": '"v1"', "If-Modified-Since": LM})
            row["conditional"] = True
        current = url
        seen = set()
        body = None
        while True:
            err, ip = self.permit(current)
            if err:
                break
            if (
                self.calls >= self.max_calls
                or self.total_cap <= self.bytes
                or now() - self.start >= self.window
                or shutil.disk_usage(LOCAL).free < 2 * 1024 * MiB
            ):
                err = "budget"
                break
            if current in seen:
                err = "cycle"
                break
            seen.add(current)
            limit = min(self.limit, self.total_cap - self.bytes)
            ms = c.get("ms", 3500 if self.local else 16000)
            row["final"] = current
            host = u.urlsplit(current).hostname
            at = utc()
            h, raw = request(
                tool,
                current,
                ip,
                head,
                limit,
                ms,
                self.server.cancel if c["case_id"] == "cancel" else None,
            )
            self.last[host] = now()
            h.update(url=current, at=at, limit=limit, ms=ms)
            self.calls += int(h["error"] != "unavailable")
            self.bytes += max(len(raw), h["read"] or 0)
            row["hops"].append(h)
            err = h["error"]
            status = h["status"]
            hdr = h["headers"]
            loc = hdr.pop("location", None)
            if h["metrics"]["remaining"]:
                raise RuntimeError("residual process")
            if err:
                break
            if (
                status != 304
                and "content-length" in hdr
                and hdr["content-length"] != str(len(raw))
            ):
                err = "incomplete"
                break
            h["content"] = signature(raw)
            if status in REDIR:
                if self.phase == "access":
                    err = "robots_redirect"
                    break
                if len(seen) > 2:
                    err = "redirect_limit"
                    break
                target = u.urljoin(current, loc or "")
                if (
                    not loc
                    or target not in self.allowed
                    or u.urlsplit(target).netloc != u.urlsplit(url).netloc
                ):
                    err = "boundary"
                    h["redirect"] = "denied"
                    break
                h["redirect"] = target
                current = target
                continue
            if status == 304:
                if (
                    prev
                    and hdr.get("etag") == head["If-None-Match"]
                    and hdr.get("last-modified") == LM
                ):
                    self.vault.get(prev)
                    row.update(version=prev, actual=prev["kind"])
                    err = "reused"
                else:
                    err = "no_base"
                break
            if status != 200:
                err = "http_" + str(status)
                if not self.local and status in (401, 403, 429, 503):
                    self.stop_hosts.add(host)
                if raw:
                    row["actual"] = kind(raw)
                break
            try:
                body = decode(
                    raw, hdr.get("content-encoding", "identity"), self.decoded
                )
            except ValueError as exc:
                err = str(exc)
                break
            row["document"] = signature(body)
            if self.phase == "access":
                err = "ok"
                row["actual"] = "policy"
                break
            row["actual"] = kind(body)
            err = inspect_body(body, c["expected"])
            if err == "ok" and not hdr.get("content-type", "").lower().startswith(
                "application/pdf" if c["expected"] == "pdf" else "text/html"
            ):
                err = "mime"
            if err == "ok":
                src = c.get("fixture")
                if self.local and not src:
                    err = "unexpected_body"
                    break
                ref = ORACLE[src] if self.local else signature(body)
                if self.local and (
                    h["content"] != self.server.events[-1]["sent"]
                    or row["document"] != ref
                ):
                    err = "integrity"
                    break
                v = self.vault.put(op, url, body, ref, c["expected"])
                row["version"] = v
                if (
                    c["case_id"] == "table"
                    and hdr.get("etag") == '"v1"'
                    and hdr.get("last-modified") == LM
                ):
                    self.baseline[(rid, url)] = v
            break
        row.update(outcome=err, elapsed_ms=round(1000 * (now() - t), 2))
        if self.local:
            drain(self.server)
            row["origin"] = self.server.events[start:]
        if row["version"]:
            self.reopens.append(
                dict(
                    operation_id=op,
                    version=row["version"],
                    fixture=c.get("fixture"),
                    url=url,
                    at=row["at"],
                    export=rid == "T1-1-A" and c["case_id"] in ("table", "pdf"),
                )
            )
        return row, body

    def controls(self):
        tests(OUT)
        for i, order in enumerate(("AB", "BA", "AR", "RA"), 1):
            for tool in order:
                with origin() as server:
                    self.server = server
                    self.allowed = {
                        server.url + p for p in server.paths if p != "/forbidden"
                    }
                    self.allowed.add(server.url + "/missing")
                    for c in rows("cases.jsonl"):
                        r, _ = self.operate(
                            c, tool, "T1-" + str(i), server.url + c["path"]
                        )
                        if r["outcome"] != c["expect"]:
                            print(
                                r["operation_id"],
                                r["outcome"],
                                "expected",
                                c["expect"],
                                flush=True,
                            )
                        if any(
                            e["path"] in ("/forbidden", "/unexpected")
                            for e in r["origin"]
                        ) or (r["version"] and c["expect"] not in ("ok", "reused")):
                            self.finish()
                            raise RuntimeError("boundary or false positive")
                print(i, tool, self.calls, round(now() - self.start, 2), flush=True)

    def render(self):
        with origin() as s:
            self.server = s
            self.allowed = {s.url + "/root"}
            base, _ = self.operate(
                dict(case_id="root", path="/root", expected="html", fixture="root.dat"),
                "A",
                "T2",
                s.url + "/root",
            )
            if base["outcome"] != "ok":
                return
            home = self.folder / "home"
            home.mkdir()
            env = {
                k: v
                for k, v in os.environ.items()
                if k.upper()
                in (
                    "SYSTEMROOT",
                    "WINDIR",
                    "COMSPEC",
                    "PATH",
                    "PATHEXT",
                    "LOCALAPPDATA",
                    "PROGRAMDATA",
                    "PROGRAMFILES",
                    "PROGRAMFILES(X86)",
                    "APPDATA",
                    "SYSTEMDRIVE",
                    "NUMBER_OF_PROCESSORS",
                    "PROCESSOR_ARCHITECTURE",
                )
            }
            env.update(
                CRAWL4_AI_BASE_DIRECTORY=str(home),
                USERPROFILE=str(home),
                HOME=str(home),
                TEMP=str(home),
                TMP=str(home),
                CRAWL4AI_CHROMIUM_SANDBOX="true",
                PYTHONUTF8="1",
                PYTHONDONTWRITEBYTECODE="1",
                PLAYWRIGHT_BROWSERS_PATH=str(
                    Path(os.environ["LOCALAPPDATA"]) / "ms-playwright"
                ),
            )
            idx = len(s.events)
            at = utc()
            _, metrics = run(
                [str(BROWSER), "-B", "render.py"],
                dict(home=str(home), base=s.url),
                65,
                env=env,
            )
            drain(s)
            extra = s.events[idx:]
            detail = (
                read(home / "result.json")
                if (home / "result.json").exists()
                else dict(error="no_result")
            )
            observed = {
                k: info(home / k)
                for k in ("root", "dom", "returned", "pdf")
                if (home / k).exists()
            }
            self.calls += len(extra)
            self.bytes += sum(e["sent"]["bytes"] for e in extra)
            save(
                OUT / "browser.json",
                dict(
                    operation_id="T2-D",
                    tool="D",
                    at=at,
                    metrics=metrics,
                    origin=extra,
                    observed=observed,
                    browser=detail,
                    home_disk=sum(
                        p.stat().st_size for p in home.rglob("*") if p.is_file()
                    ),
                ),
            )
            if (
                metrics["remaining"]
                or self.calls > 4
                or any(
                    e["path"] not in ("/root", "/row.js", "/download") for e in extra
                )
            ):
                raise RuntimeError("browser scope")
            for name, file in [("root", "root.dat"), ("pdf", "sample.pdf")]:
                if observed.get(name) == ORACLE[file]:
                    body = (home / name).read_bytes()
                    id_ = "T2-D-" + name
                    url = s.url + ("/root" if name == "root" else "/download")
                    v = self.vault.put(
                        id_,
                        url,
                        body,
                        ORACLE[file],
                        "html" if name == "root" else "pdf",
                    )
                    self.reopens.append(
                        dict(operation_id=id_, version=v, url=url, at=at)
                    )
            for k in observed:
                (OUT / ("render-" + k + ".dat")).write_bytes((home / k).read_bytes())

    def access(self):
        self.allowed = set(ROBOTS)
        gate = []
        for i, url in enumerate(ROBOTS, 1):
            r, b = self.operate(
                dict(case_id="robots" + str(i), expected="policy"), "A", "gate", url
            )
            policy = None
            if r["outcome"] == "ok" and b and kind(b) == "unknown":
                policy = RobotFileParser()
                policy.parse(b.decode("utf-8-sig", "replace").splitlines())
            for c in INPUTS:
                if u.urlsplit(c["url"]).hostname != u.urlsplit(url).hostname:
                    continue
                why = "robots_unavailable"
                if r["outcome"] in ("http_404", "http_410"):
                    why = "absent"
                elif policy:
                    why = (
                        "rules_allow"
                        if policy.can_fetch(UA, c["url"])
                        else "rules_deny"
                    )
                    if (policy.crawl_delay(UA) or 0) > 1 or policy.request_rate(UA):
                        why = "rate"
                gate.append(
                    dict(
                        case_id=c["case_id"],
                        url=c["url"],
                        source_id=c["source_id"],
                        checked=utc(),
                        operation_id=r["operation_id"],
                        allowed=why in ("absent", "rules_allow"),
                        reason=why,
                    )
                )
            print(url, r["outcome"], flush=True)
        write(OUT / "access.jsonl", sorted(gate, key=lambda g: g["case_id"]))

    def public(self):
        data = rows(OUT / "access.jsonl")
        assert len(data) == 14 and all(type(x.get("allowed")) is bool for x in data)
        assert [x["url"] for x in data] == [c["url"] for c in INPUTS]
        assert (
            min(datetime.datetime.fromisoformat(x["checked"]).timestamp() for x in data)
            > time.time() - 1800
        )
        self.allowed = {x["url"] for x in data if x["allowed"]}
        for c in INPUTS:
            for tool in c["order"]:
                r, _ = self.operate(c, tool, "T3", c["url"])
                if not r["allowed"]:
                    r["outcome"] = "access_excluded"
                print(r["operation_id"], r["outcome"], flush=True)

    def finish(self):
        check_metrics = None
        log = "robots" if self.phase == "access" else self.phase
        write(OUT / (log + ".jsonl"), self.receipts)
        if self.reopens:
            src = self.folder / "index"
            write(src, self.reopens)
            out = OUT / (self.phase + "-reopen.jsonl")
            _, check_metrics = run(
                [sys.executable, "-B", "reopen.py"],
                dict(
                    input=str(src),
                    out=str(out),
                    exports=str(OUT),
                    vault=str(self.vault.root),
                ),
                90,
            )
            assert check_metrics["exit"] == 0 and len(rows(out)) == len(self.reopens), (
                check_metrics
            )
        audit = dict(
            start_utc=self.at,
            end_utc=utc(),
            phase=self.phase,
            source_calls=self.calls,
            api_calls=0,
            explicit_fees=0,
            body_meter=self.bytes,
            store_bytes=sum(x.stat().st_size for x in self.vault.root.iterdir()),
            store_objects=len(list(self.vault.root.iterdir())),
            reader=check_metrics,
            controller_cpu_ms=round(1000 * (time.process_time() - self.cpu), 2),
            elapsed_ms=round(1000 * (now() - self.start), 2),
        )
        return audit


def main():
    phase = sys.argv[1]
    assert phase in ("local", "render", "access", "public")
    assert inputs() == INPUTS and {p.name: info(p) for p in FIX.iterdir()} == ORACLE
    for k, v in read("freeze.json").items():
        assert info(k)["sha256"] == v, k
    LOCAL.mkdir(exist_ok=True)
    OUT.mkdir(exist_ok=True)
    assert not (OUT / (phase + ".jsonl")).exists()
    if phase == "access":
        assert not (OUT / "robots.jsonl").exists()
    if phase in ("access", "public"):
        assert len(rows(OUT / "local.jsonl")) == 200
        assert all(r["reopened"] for r in rows(OUT / "local-reopen.jsonl"))
    if phase == "public":
        rel = "experiments/EXP-004-web-data-acquisition/wda-01/results/access.jsonl"
        assert (
            subprocess.check_output(["git", "show", "HEAD:" + rel])
            == (OUT / "access.jsonl").read_bytes()
        )
    with tempfile.TemporaryDirectory(dir=LOCAL) as folder:
        c = Campaign(Path(folder), phase)
        c.at = utc()
        getattr(c, {"local": "controls"}.get(phase, phase))()
        audit = c.finish()
    audit["temp_deleted"] = not Path(folder).exists()
    save(OUT / (phase + "-cost.json"), audit)
    print(audit)


if __name__ == "__main__":
    main()
