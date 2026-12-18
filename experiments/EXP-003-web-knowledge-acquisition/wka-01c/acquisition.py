"""One approved collection only. Offline replay uses journal and projections."""

import json
import re
import time
from urllib.parse import quote
from urllib.robotparser import RobotFileParser
from common import ROOT, archive, get, put, check, now, sha, group

SITE = {"L": "https://ru.wikipedia.org", "I": "https://ppt.tatarstan.ru"}
UA = "DeszoExperiments/0.2 (https://github.com/deszo-dev/deszo_experiments; Russian document research)"
NEWS = "/index.htm/news/"
OUT = ROOT / "sources"


def targets(s, q):
    return (
        ["/wiki/" + quote(t) for t in q["dev"] + q["fresh"]]
        if s == "L"
        else [NEWS + "?page=" + str(p) for p in q["archive"]]
    )


def licensed(s, data):
    from lxml import html

    doc = html.fromstring(data.decode("utf8"))
    if s == "I":
        from acquire import RIGHTS, clean

        return RIGHTS in clean(doc.text_content())
    return any(
        x.startswith("https://creativecommons.org/licenses/by-sa/4.0/")
        for x in doc.xpath('//link[@rel="license"]/@href')
    )


def shortlist(raw, seen):
    from bs4 import BeautifulSoup
    from acquire import clean
    from industry import NAME

    for el in BeautifulSoup(raw.decode("utf8"), "lxml").select(".list a.list__link"):
        path = el.get("href", "")
        found = NAME.findall(clean(el.get_text(" ", strip=True)))
        if len(found) != 1 or not re.fullmatch(NEWS + r"\d+\.htm", path):
            continue
        key = group(found[0])
        short = re.sub(r"^(?:ук)?(?:ооо|[опз]?ао)", "", key)
        if not short or key in seen or any(x.endswith(short) for x in seen):
            continue
        seen.add(key)
        yield path


def acquire(retry_wiki=False):
    import requests

    seen = {d["family"] for d in archive()}
    q = get(ROOT / "queue.json")
    if retry_wiki:
        attempts = [
            json.loads(line) for line in (OUT / "log.jsonl").read_bytes().splitlines()
        ]
        wiki = [r for r in attempts if r["series"] == "L"]
        check(
            len(wiki) == 1
            and wiki[0].get("error") == "ReadTimeout"
            and wiki[0]["seq"] == 0
            and "status" not in wiki[0],
            "retry ineligible",
        )
    else:
        OUT.mkdir(exist_ok=False)
    for s in (("L",) if retry_wiki else ("L", "I")):
        rules = RobotFileParser()
        paths = targets(s, q)
        check(len(paths) == (12 if s == "L" else 4), "queue")
        articles = []
        stop = False

        def fetch(name, route, seq):
            nonlocal stop
            url = SITE[s] + route
            if seq:
                if not rules.can_fetch(UA, url):
                    stop = True
                    return None
                time.sleep(max(2.5, rules.crawl_delay(UA) or 0))
            row = dict(name=name, series=s, url=url, seq=seq)
            start = time.monotonic()
            data = None
            try:
                with requests.get(
                    url,
                    headers={"User-Agent": UA},
                    allow_redirects=False,
                    stream=True,
                    timeout=(45 if retry_wiki else 10, 45 if retry_wiki else 35),
                ) as r:
                    row.update(
                        status=r.status_code,
                        mime=r.headers.get("Content-Type"),
                        final=r.url,
                    )
                    if r.status_code == 200:
                        buf = bytearray()
                        for part in r.iter_content(65536):
                            buf.extend(part)
                            if len(buf) > 20_000_000:
                                raise ValueError("too large")
                        if not seq:
                            rules.parse(buf.decode("utf-8-sig").splitlines())
                        elif not licensed(s, buf):
                            raise ValueError("license")
                        data = bytes(buf)
                        row.update(size=len(data), sha256=sha(data))
                        with (OUT / name).open("xb") as f:
                            f.write(data)
                    if r.status_code in (403, 429):
                        stop = True
            except (ValueError, requests.RequestException) as e:
                row["error"] = type(e).__name__
            row.update(utc=now(), elapsed=round(time.monotonic() - start, 3))
            with (OUT / "log.jsonl").open("a", encoding="utf8", newline="\n") as f:
                f.write(json.dumps(row) + "\n")
            print(
                name,
                row.get("status"),
                row.get("size"),
                row.get("error", ""),
                flush=True,
            )
            return data

        if not fetch(s + "0", "/robots.txt", 0):
            continue
        for i, path in enumerate(paths, 1):
            if stop:
                break
            data = fetch(("nav" if s == "I" else "L") + str(i), path, i)
            if data and s == "I":
                articles.extend(shortlist(data, seen))
                if len(articles) >= 10:
                    break
        if s == "I" and not stop:
            articles = articles[:10]
            put(OUT / "queue-I.json", dict(utc=now(), paths=articles))
            for i, path in enumerate(articles, 1):
                if stop:
                    break
                fetch("I" + str(i), path, i)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--collect", required=True, action="store_true")
    parser.add_argument("--retry-wiki-robots", action="store_true")
    acquire(parser.parse_args().retry_wiki_robots)
