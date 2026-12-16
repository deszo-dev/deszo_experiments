"""Independent verifier. Consumes the unordered contract only, never ranks or choice metadata."""

import io
import re
import sys
import time

from core import (
    CASES,
    CFG,
    LOCAL,
    ROOT,
    A,
    compact,
    dump,
    fold,
    js,
    now,
    read,
    require,
    rows,
    sha,
    valid_url,
    within,
    write,
)

sys.path.insert(0, str(A))
import fetch as transport

sys.path.remove(str(A))
sys.path.insert(0, str(ROOT.parent / "wda-01"))
from robots_policy import check_once
sys.path.pop(0)
import psutil
from lxml import html
from pypdf import PdfReader

ORACLE = js(ROOT / "oracle.json")
COPIES = LOCAL / "bodies"
JOURNAL = LOCAL / "requests.jsonl"
UA = "WDA00B"
transport.C = CFG
transport.UA = UA
transport.JOURNAL = JOURNAL
transport.LOCAL = LOCAL


def match(text, token):
    if re.fullmatch(r"\d+\.\d+", token):
        return bool(re.search(r"(?<!\d)" + re.escape(token) + r"(?!\d)", fold(text)))
    return any(compact(s) in compact(text) for s in token.split("|"))


def document(body, mime):
    if mime == "application/pdf":
        if b"%PDF-" not in body[:1024]:
            raise ValueError("signature")
        pdf = PdfReader(io.BytesIO(body))
        if len(pdf.pages) > 600:
            raise ValueError("page_limit")
        blocks = [(str(i), page.extract_text()) for i, page in enumerate(pdf.pages, 1)]
        producer = "pypdf/6.21.4 extract_text"
    else:
        try:
            data = body.decode("utf-8-sig")
        except UnicodeError:
            data = body
        doc = html.fromstring(data, parser=html.HTMLParser(no_network=True, recover=True))
        text = " ".join(
            doc.xpath("//body//text()[not(ancestor::script or ancestor::style or ancestor::noscript)]")
        )
        blocks = [("title", " ".join(doc.xpath("//title/text()"))), ("body", text)]
        producer = "lxml/5.2.2 title and visible text excluding script/style/noscript"
    buf = bytearray()
    index = []
    for label, content in blocks:
        start = len(buf)
        buf.extend(content.encode())
        index.append([label, start, len(buf)])
        buf.append(12)
    return bytes(buf), dict(
        id="view-" + sha(bytes(buf))[:20],
        producer=producer,
        sha256=sha(bytes(buf)),
        bytes=len(buf),
        encoding="utf-8",
        blocks=index,
    )


def preliminary(case, mime, view, meta):
    expected = "application/pdf" if CASES[case]["format"] == "pdf" else "text/html"
    if mime != expected:
        return dict(state="no", reason="wrong_format")
    if not meta:
        return dict(state="unknown", reason="no_representation")
    parts = [(key, view[a:b].decode()) for key, a, b in meta["blocks"] if key != "title"]
    text = "\n".join(t for k, t in parts)
    if not text.strip():
        return dict(state="unknown", reason="empty_body")
    term_sets = [[key for key, t in parts if match(t, w)] for w in ORACLE[case][1]]
    language = case == "A2" or bool(re.search("[а-яё]", fold(text)))
    # Context review also checks apparent negatives for encoding, partial text and ambiguous versions.
    return dict(state="review", language=language, term_blocks=term_sets, all_terms=all(term_sets))


def domains_for(cases):
    return sorted({host for c in cases for host in ORACLE[c][0]})


class Batch(transport.Batch):
    def __init__(self):
        super().__init__()
        self.start = time.monotonic()
        self.stored = 0
        self.views = {}
        self.process = psutil.Process()
        self.ledger = {}

    def robots(self, url, domains):
        # The caller has already checked every requirement and allowed issuer.
        if not any(within(url, domain) for domain in domains):
            return "robots_unavailable", []
        return check_once(url, UA, self.get, self.rules)

    def get(self, u, kind):
        if (
            time.monotonic() - self.start >= CFG["fetch_window"]
            or self.stored + self.received >= CFG["max_local_bytes"] - CFG["fetch_bytes"]
            or not valid_url(u, {})
        ):
            return {"url": u, "status": "stop"}, b"", None
        r, b, n = super().get(u, kind)
        if r.get("operation_id"):
            self.ledger[r["operation_id"]] = r
        return r, b, n

    def verify(self, job):
        url = job["url"]
        cs = job["requirements"]
        domains = domains_for(cs)
        require(sha(url)[:20] == job["source_id"][2:], "url hash")
        require(
            all(valid_url(url, CASES[c]) and any(within(url, d) for d in ORACLE[c][0]) for c in cs), "scope"
        )
        row = dict(
            source_id=job["source_id"],
            url=url,
            requirements=cs,
            trace=[],
            started=now(),
            final=None,
            http=None,
            bytes=None,
            mime=None,
            sha256=None,
            view=None,
            preliminary={},
            parse_id=None,
        )
        current = url
        for i in range(CFG["redirects"] + 1):
            if not all(
                valid_url(current, CASES[c]) and any(within(current, d) for d in ORACLE[c][0]) for c in cs
            ):
                return dict(row, status="redirect_denied")
            policy, trace = self.robots(current, domains)
            row["trace"].extend([x for x in trace if x])
            if policy != "ok":
                return dict(row, status=policy)
            get, body, target = self.get(current, "fetch")
            if get.get("operation_id"):
                row["trace"].append(get["operation_id"])
            row.update(http=get.get("http"), mime=get.get("mime"))
            if get["status"] != "redirect":
                break
            if not target:
                return dict(row, status="invalid_redirect")
            current = target
        else:
            return dict(row, status="redirect_limit")
        row["final"] = current
        if get["status"] != "ok":
            return dict(row, status=get["status"])
        digest = sha(body)
        row.update(bytes=len(body), sha256=digest)
        if row["mime"] not in ("text/html", "application/pdf"):
            return dict(row, status="other_mime")
        key = (digest, row["mime"])
        if key not in self.views:
            op = "parse-" + digest[:16] + "-" + row["mime"].split("/")[-1]
            raw = COPIES / (digest + ".bin")
            if not raw.exists():
                raw.write_bytes(body)
                self.stored += len(body)
            t, cpu = time.monotonic(), time.process_time()
            view, meta, state = b"", None, "ok"
            try:
                view, meta = document(body, row["mime"])
                if (
                    len(view) > 24 * 1024 * 1024
                    or self.stored + len(view) > CFG["max_local_bytes"] - 2 * CFG["fetch_bytes"]
                ):
                    raise OverflowError("view")
                (COPIES / (digest + ".txt")).write_bytes(view)
                self.stored += len(view)
            except Exception as exc:
                state = "parse_" + type(exc).__name__
                view, meta = b"", None
            cost = dict(
                operation_id=op,
                kind="parse",
                status=state,
                cpu_s=round(time.process_time() - cpu, 5),
                elapsed=round(time.monotonic() - t, 5),
                bytes=0,
                disk_bytes=len(body) + len(view),
                peak_rss=self.process.memory_info().rss,
            )
            self.ledger[op] = cost
            self.views[key] = (op, state, meta)
        op, state, meta = self.views[key]
        row.update(view=meta, parse_id=op)
        if meta:
            view = (COPIES / (digest + ".txt")).read_bytes()
            require(sha(view) == meta["sha256"], "view integrity")
        else:
            view = b""
        row["preliminary"] = {c: preliminary(c, row["mime"], view, meta) for c in cs}
        return dict(row, status=state)


def main():
    todo = LOCAL / "blind.jsonl"
    require(sha(read(todo)) == read(ROOT / "blind.sha256").split()[0], "blind hash")
    require(not JOURNAL.exists(), "no repeat")
    COPIES.mkdir(exist_ok=False)
    JOURNAL.touch(exist_ok=False)
    b = Batch()
    docs = LOCAL / "documents.jsonl"
    docs.touch(exist_ok=False)
    for job in rows(todo):
        require(set(job) == {"url", "requirements", "source_id"}, "unexpected input")
        row = b.verify(job)
        row.update(ended=now(), trace=list(dict.fromkeys(row["trace"])))
        with docs.open("ab") as f:
            f.write((dump(row) + "\n").encode())
        print(row["source_id"], row["status"], row["http"], row["bytes"], flush=True)
    write(
        LOCAL / "ledger.json",
        dict(
            ops=b.ledger,
            total_s=round(time.monotonic() - b.start, 4),
            requests=b.requests,
            total_bytes=b.received,
            total_storage=b.stored,
            peak_rss=getattr(b.process.memory_info(), "peak_wset", None),
        ),
        exclusive=True,
    )


if __name__ == "__main__" and sys.argv[1:] == ["--live"]:
    main()
