"""Optional acquisition only. Never imported by an offline audit."""

import json
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import time
import urllib.robotparser
from urllib.parse import quote
import requests

ROOT = Path(__file__).resolve().parents[1] / ".local/wka-01b"
SITE = "https://ru.wikipedia.org/"
UA = "DeszoExperiments/0.1 (https://github.com/deszo-dev/deszo_experiments; Russian-language document research)"


def acquire():
    out = ROOT / "wiki"
    out.mkdir(exist_ok=False)
    rules = urllib.robotparser.RobotFileParser()
    urls = ["robots.txt"] + [
        "wiki/" + quote(t)
        for titles in json.loads((ROOT / "freeze.json").read_bytes())[
            "articles"
        ].values()
        for t in titles
    ]
    for i, name in enumerate(urls):
        url = SITE + name
        if i:
            time.sleep(2.5)
            if not rules.can_fetch(UA, url):
                raise ValueError("robots")
        row = dict(url=url, seq=i)
        start = time.monotonic()
        try:
            with requests.get(
                url,
                headers={"User-Agent": UA},
                timeout=30,
                allow_redirects=False,
                stream=True,
            ) as r:
                row.update(
                    status=r.status_code,
                    mime=r.headers.get("Content-Type"),
                    final=r.url,
                )
                if r.status_code == 200:
                    raw = bytearray()
                    for block in r.iter_content(65536):
                        raw.extend(block)
                        if len(raw) > 20_000_000:
                            raise ValueError("size limit")
                    if not i:
                        rules.parse(raw.decode("utf-8-sig").splitlines())
                    row.update(size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
                    (out / str(i)).write_bytes(raw)
        except requests.RequestException as e:
            row.update(error=type(e).__name__)
        row.update(
            utc=datetime.now(timezone.utc).isoformat(),
            elapsed=round(time.monotonic() - start, 3),
        )
        with (out / "journal.jsonl").open("a", encoding="utf8") as log:
            log.write(json.dumps(row) + "\n")
        print(i, row.get("status"), row.get("size"), flush=True)
        if not i and row.get("status") != 200 or row.get("status") in (403, 429):
            break


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--collect", action="store_true", required=True)
    parser.parse_args()
    acquire()
