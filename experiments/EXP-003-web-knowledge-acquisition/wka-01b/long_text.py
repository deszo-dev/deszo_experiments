"""Reconstruct article projections from preserved HTML, with revision and DOM locations."""

import json
import re
from lxml import html
from prepare import BASE, CUT, check, get, group, make_doc, sha, authored

LICENSE = "https://creativecommons.org/licenses/by-sa/4.0/"
PATH = "//h1 | //section/p | //section/div/h2 | //section/div/h3 | //section/div/h4"


def project(row, data):
    check(row["sha256"] == sha(data) and row["size"] == len(data), "wiki version")
    raw = data.decode("utf8")
    page = html.fromstring(raw)
    check(
        any(h.startswith(LICENSE) for h in page.xpath('//link[@rel="license"]/@href')),
        "license",
    )
    revision = re.search(r'"wgRevisionId":(\d+)', raw)[1]
    published = re.search(r'"dateModified":"([^"]+)"', raw)[1]
    check(published[:10] <= CUT, "revision too late")
    tree = page.getroottree()
    chunks = []
    last = 0
    for node in page.xpath(PATH):
        if node.xpath(
            "ancestor::blockquote|ancestor::table|ancestor::figure|ancestor::aside"
        ):
            continue
        if node.tag == "h2" and node.text_content().strip() in {
            "Примечания",
            "См. также",
            "Ссылки",
            "Литература",
        }:
            break
        path = tree.getpath(node)
        for extra in node.xpath(
            ".//sup|.//style|.//script|.//q|.//cite|.//span[contains(@class,'mw-editsection')]"
        ):
            if extra.tag in ("q", "cite"):
                break
            extra.drop_tree()
        else:
            text = " ".join(node.text_content().split())
            if not text or re.search(
                r"(?:@|https?://|\+7\s?[\d(]|«[^»]{100,}»|\d{8,})", text
            ):
                continue
            if node.tag != "p":
                last = len(chunks)
            chunks.append(
                (
                    "paragraph" if node.tag == "p" else "heading",
                    text,
                    dict(path=path, section="b" + str(last)),
                )
            )
    if len(chunks) < 12 or sum(len(x[1]) for x in chunks) < 6000:
        return None
    title = chunks[0][1]
    check(chunks[0][2]["path"].endswith("/h1"), "heading")
    url = page.xpath('//link[@rel="canonical"]/@href')[0]
    stable = "https://ru.wikipedia.org/w/index.php?oldid=" + revision
    source = dict(
        origin=row["url"],
        url=url,
        publisher="Русская Википедия",
        title=title,
        published_at=published,
        retrieved_at=row["utc"],
        revision=stable,
        rights="CC BY-SA 4.0",
        attribution=f"Участники Википедии. {title}. {stable} · {url} · {LICENSE} Текст сокращён, оформление, ссылки и сноски удалены, пробелы нормализованы. Производное представление под CC BY-SA 4.0.",
    )
    orig = dict(
        ref="wiki/" + str(row["seq"]),
        sha256=row["sha256"],
        mime=row["mime"],
        size=len(data),
    )
    result = make_doc(
        source,
        orig,
        "ru-wiki-dom/1",
        chunks,
        "организация публикации",
        title,
        group(title),
        "dev" if row["seq"] <= 4 else "closed",
        "L",
        [
            "paragraphs only",
            "lists, tables, references, external quotes and contact-like paragraphs excluded",
            "site navigation, media, whitespace and links omitted",
        ],
    )
    result.update(series=result.pop("format"), withdrawn=[])
    result.pop("role")
    return result


def articles():
    directory = BASE / "wiki"
    frozen = get(BASE / "freeze.json")
    queue = sum(frozen["articles"].values(), [])
    from urllib.parse import unquote

    rows = [
        json.loads(line)
        for line in (directory / "journal.jsonl").read_bytes().splitlines()
    ]
    check(sha((directory / "0").read_bytes()) == rows[0]["sha256"], "robots")
    result = {}
    for row in rows[1:]:
        i = row["seq"]
        check(unquote(row["url"]).split("/wiki/")[-1] == queue[i - 1], "queue order")
        if row.get("status") == 200:
            item = project(row, (directory / str(i)).read_bytes())
            if item:
                result[i] = item
    return result


def reviewed():
    docs = articles()
    for line in (BASE / "long.psv").read_text("utf8").splitlines():
        key, indices, q, value, unit, when, mood = line.split("|")
        d = docs[int(key)]
        d["jobs"].append(
            authored(
                d,
                list(map(int, indices.split(","))),
                q,
                "supported",
                value,
                mood,
                "long",
                when or None,
                unit or None,
            )
        )
    check(all(len(d["jobs"]) >= 2 for d in docs.values()), "unreviewed document")
    return list(docs.values())
