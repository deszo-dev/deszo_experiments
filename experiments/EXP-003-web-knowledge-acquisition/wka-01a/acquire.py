"""Network step for the CC BY alternative. Read only the listed ministry news."""

import argparse
import hashlib
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.robotparser import RobotFileParser

import requests
from bs4 import BeautifulSoup

BASE = "https://ppt.tatarstan.ru"
NEWS = "/index.htm/news/"
PAGES = [1, *range(5, 101, 5), 2, 3, 4, 6, 7, 8, 9]
FORM = re.compile(r"\b(ООО|[ОПЗ]?АО)\b", re.I)
RIGHTS = "Creative Commons Attribution 4.0 International"
ROOT = Path(__file__).resolve().parents[1] / ".local/wka-01a"
AGENT = "WKA-corpus/1.0 (research, 30 articles)"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def clean(value):
    return " ".join(value.split())


def collect(directory):
    directory.mkdir(parents=True, exist_ok=True)
    session = requests.Session()
    session.headers["User-Agent"] = AGENT
    robots = RobotFileParser()
    receipts = directory / "ledger.jsonl"
    seen = {}
    if receipts.exists():
        for line in receipts.read_text("utf8").splitlines():
            record = json.loads(line)
            seen[record["path"]] = record

    def read(path, key):
        assert re.fullmatch(
            r"/robots\.txt|/index\.htm/news/(?:\?page=\d+|\d+\.htm)?", path
        )
        if path != "/robots.txt" and not robots.can_fetch(AGENT, BASE + path):
            raise RuntimeError("robots")
        target = directory / key
        if path in seen:
            meta = seen[path]
            if meta["status"] != 200:
                return None
            data = target.read_bytes()
            if digest(data) != meta["sha256"]:
                raise ValueError("changed upstream snapshot")
        else:
            time.sleep(1.25)
            start = time.monotonic()
            r = session.get(BASE + path, timeout=(8, 28), allow_redirects=False)
            data = r.content
            meta = dict(
                path=path,
                status=r.status_code,
                sha256=digest(data),
                size=len(data),
                received=datetime.now(timezone.utc).isoformat(),
                file=key,
                elapsed=round(time.monotonic() - start, 3),
                mime=r.headers.get("Content-Type"),
            )
            if r.status_code == 200:
                if path != "/robots.txt":
                    if RIGHTS not in clean(
                        BeautifulSoup(data, "lxml").get_text(" ", strip=True)
                    ):
                        raise ValueError("no CC BY notice")
                with target.open("xb") as out:
                    out.write(data)
            with receipts.open("a", encoding="utf8", newline="\n") as f:
                print(json.dumps(meta, ensure_ascii=False), file=f)
            print(key, meta["status"], meta["size"], flush=True)
            if r.status_code != 200:
                r.raise_for_status()
                raise RuntimeError("unexpected redirect")
        return data.decode("utf-8-sig")

    robots.parse(read("/robots.txt", "robots.txt").splitlines())
    links, companies = set(), set()
    for page in PAGES:
        html = read(NEWS + (f"?page={page}" if page > 1 else ""), f"list-{page}.html")
        if html is None:
            raise ValueError("incomplete archive")
        for item in BeautifulSoup(html, "lxml").select(".list a.list__link"):
            path = item.get("href", "")
            heading = clean(item.get_text(" ", strip=True))
            if (
                not re.fullmatch(NEWS + r"\d+\.htm", path)
                or path in links
                or not FORM.search(heading)
            ):
                continue
            name = re.search(r'\b(?:ООО|[ОПЗ]?АО)\s*[«"]([^»"]+)', heading, re.I)
            company = clean(name[1]).casefold() if name else path
            if company in companies:
                continue
            links.add(path)
            data = read(path, path.rsplit("/", 1)[1])
            if data:
                doc = BeautifulSoup(data, "lxml")
                body = doc.select_one(".content__main .article")
                if (
                    body
                    and body.select_one(".article__photo-date")
                    and doc.select_one(".content__main h1")
                    and len(
                        clean(
                            " ".join(
                                p.get_text()
                                for p in body.select(":scope > p, :scope > ul")
                            )
                        )
                    )
                    >= 180
                ):
                    companies.add(company)
            if len(companies) >= 30 or len(links) >= 50:
                return


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--collect", action="store_true", required=True)
    ap.parse_args()
    collect(ROOT / "html")
