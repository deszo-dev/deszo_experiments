"""Offline source replay, including the archived choice of articles."""

import json
import re
from urllib.robotparser import RobotFileParser
from common import CUT, ROOT, archive, get, group, check, put, sha, now
from acquisition import OUT, SITE, UA, licensed, targets, shortlist
from prepare import make_doc
from industry import parse, independent_html, INDUSTRY
from long_text import project
from bundle import check_groups


def industrial(row, raw):
    chunks, subject, date = parse(raw)
    independent_html(raw, chunks, subject, date)
    check(date <= CUT, "publication date")
    if len(chunks) < 2 or sum(len(t) for _, t, _ in chunks[1:]) < 180:
        return None
    url = row["url"]
    # Retain the limits of the projection and avoid third-party quotations.
    chunks = [c for c in chunks if not c[1].startswith(("«", "#"))]
    src = dict(
        origin=url,
        url=url,
        publisher=INDUSTRY,
        title=chunks[0][1],
        published_at=date,
        retrieved_at=row["utc"],
        rights="CC BY 4.0",
        attribution=f"{INDUSTRY}. {chunks[0][1]}. {url} · https://creativecommons.org/licenses/by/4.0/ · Без иллюстраций, оформления, отдельных цитат и хештегов, пробелы нормализованы.",
    )
    orig = dict(
        ref="sources/" + row["name"], sha256=sha(raw), mime=row["mime"], size=len(raw)
    )
    d = make_doc(
        src,
        orig,
        "ppt-dom/3",
        chunks,
        "организация публикации",
        subject,
        group(subject),
        "closed",
        "I",
        ["navigation, photos, standalone quotations, tags, formatting, whitespace"],
    )
    d["series"] = d.pop("format")
    d.pop("role")
    return d


def reconstruct():
    prior = archive()
    seen = {d["family"] for d in prior}
    q = get(ROOT / "queue.json")
    paths = {s: targets(s, q) for s in "IL"}
    articles = []
    order = get(OUT / "queue-I.json")
    rules = {}
    result = {}
    rejected = {}
    journal = [
        json.loads(line) for line in (OUT / "log.jsonl").read_bytes().splitlines()
    ]
    used = set()
    for row in journal:
        s, name, i = row["series"], row["name"], row["seq"]
        if row.get("status") != 200:
            rejected[name + "-" + row["utc"]] = row.get("error", str(row.get("status")))
            continue
        check(name == s + str(i) or s == "I" and name == "nav" + str(i), "path")
        check(name not in used, "repeated acquisition")
        used.add(name)
        data = (OUT / name).read_bytes()
        check(
            sha(data) == row["sha256"] and len(data) == row["size"] <= 20_000_000,
            "source drift",
        )
        if not i:
            check(row["url"] == SITE[s] + "/robots.txt", "robots source")
            rules[s] = RobotFileParser()
            rules[s].parse(data.decode("utf-8-sig").splitlines())
            continue
        nav = name.startswith("nav")
        path = paths[s][i - 1] if s == "L" or nav else order["paths"][i - 1]
        check(
            SITE[s] + path == row["url"] == row["final"]
            and rules[s].can_fetch(UA, row["url"])
            and licensed(s, data),
            "rights or queue",
        )
        if nav:
            articles.extend(shortlist(data, seen))
            continue
        if s == "I":
            check(order["utc"] < row["utc"], "unfrozen queue")
            d = industrial(row, data)
        else:
            d = project(row, data)
            if d:
                d.pop("withdrawn")
                d["doc"]["original"]["ref"] = "sources/" + name
        if d:
            result[name] = d
        else:
            rejected[name] = "projection below threshold"
    check(articles[:10] == order["paths"] and len(used) == 27, "acquisition ledger")
    # All v2 families are forbidden in the new holdout, including the old holdout.
    for d in prior:
        d["split"] = "dev"
    all_docs = prior + list(result.values())
    closest = check_groups(all_docs)
    check(
        len({d["doc"]["representation"]["sha256"] for d in all_docs}) == len(all_docs),
        "reprint",
    )
    hits = []
    for name, d in result.items():
        text = group(d["doc"]["representation"]["text"])
        for other in all_docs:
            if d["split"] == other["split"]:
                continue
            alias = re.sub("^(?:укооо|п?ао|зао|ооо)", "", other["family"]).removesuffix(
                "компания"
            )
            if len(alias) >= 4 and alias in text:
                hits.append([name, alias])
    registry = dict(
        closest=closest,
        rejected=rejected,
        hits=hits,
        queue=sha((OUT / "queue-I.json").read_bytes()),
        journal=sha((OUT / "log.jsonl").read_bytes()),
        prior=[dict(family=d["family"], version=d["doc"]["version_id"]) for d in prior],
        additions={
            name: dict(
                family=d["family"],
                version=d["doc"]["version_id"],
                split=d["split"],
                representation=d["doc"]["representation"]["sha256"],
            )
            for name, d in result.items()
        },
    )
    return result, registry


if __name__ == "__main__":
    docs, registry = reconstruct()
    put(ROOT / "registry.json", dict(utc=now(), registry=registry))
    put(ROOT / "articles.json", docs)
    print(len(docs), registry["closest"], registry["hits"], registry["rejected"])
