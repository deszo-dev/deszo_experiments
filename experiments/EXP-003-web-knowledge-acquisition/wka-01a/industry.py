"""Turn licensed industrial project articles and an independently stored review sheet into tasks."""

import json
import re
from collections import Counter

from bs4 import BeautifulSoup
from lxml import html

from acquire import BASE as SITE, RIGHTS, clean
from records import BASE, add, excerpt, group, make_doc, sha

MONTHS = "января февраля марта апреля мая июня июля августа сентября октября ноября декабря".split()
NAME = re.compile(r"(?:УК )?(?:ООО|[ОПЗ]?АО)\s+(?:(?:ГЗ|ПО|МТК) )?«[^»]+»")
NUMBER = {"двух": "2", "шести месяцев": "6"}
INDUSTRY = "Повышение производительности труда · Республика Татарстан"


def labels(paths):
    result = {}
    for path in paths:
        for row in path.read_text("utf8").splitlines():
            if not row.strip():
                continue
            if row.isdigit():
                if row in result:
                    raise ValueError("duplicate review")
                result[row] = current = []
                continue
            ix, question, *values = row.split("|")
            current.append(
                (
                    ix.startswith("?"),
                    [int(i) for i in ix.lstrip("?").split(",")],
                    question,
                    values,
                )
            )
    return result


def parse(data):
    src = html.fromstring(data.decode("utf8"))
    nodes = src.xpath(
        '//div[contains(concat(" ",normalize-space(@class)," ")," content__main ")]'
    )[0]
    body = nodes.xpath('./div[@class="article"]')[0]
    parts = nodes.xpath("./h1") + body.xpath("./p|./ul/li|./ol/li")
    chunks = []
    tree = nodes.getroottree()
    for node in parts:
        text = clean(" ".join(node.itertext()))
        if text:
            chunks.append(
                (
                    "heading"
                    if node.tag == "h1"
                    else "item"
                    if node.tag == "li"
                    else "paragraph",
                    text,
                    {"path": tree.getpath(node)},
                )
            )
    date_text = clean(
        body.xpath('.//div[@class="article__photo-date"]')[0].text_content()
    )
    day, month, year = date_text.split()[:3]
    published = f"{int(year):04}-{MONTHS.index(month) + 1:02}-{int(day):02}"
    found = NAME.findall(chunks[0][1])
    if len(found) != 1 or RIGHTS not in clean(src.text_content()):
        raise ValueError("ambiguous title or missing license")
    if re.search(r"@|\+7\s?\(|\d[\d-]{6,}", " ".join(text for _, text, _ in chunks)):
        raise ValueError("contact review required")
    return chunks, found[0], published


def independent_html(data, chunks, subject, published):
    # A second parser, independent DOM selection and date extraction, over original bytes.
    d = BeautifulSoup(data.decode("utf8"), "html.parser")
    title = clean(d.h1.get_text(" ", strip=True))
    pieces = [title]
    article = d.select_one(".article")
    for node in article.find_all(["p", "ul", "ol"], recursive=False):
        for element in (
            [node] if node.name == "p" else node.find_all("li", recursive=False)
        ):
            p = clean(element.get_text(" ", strip=True))
            if p:
                pieces.append(p)
    date = article.select_one(".article__photo-date").get_text().strip()
    year, month, day = map(int, published.split("-"))
    if (
        pieces != [s for _, s, _ in chunks]
        or subject not in title
        or not re.match(rf"0?{day} {MONTHS[month - 1]} {year}\b", clean(date))
    ):
        raise ValueError("independent HTML check failed")
    return pieces


def industrial(source=BASE):
    directory = source / "html"
    reviewed = labels(sorted(source.glob("b[0-9]*.txt")))
    receipts = [
        json.loads(s)
        for s in (directory / "ledger.jsonl").read_text("utf8").splitlines()
    ]
    articles = [r for r in receipts if r["file"].endswith(".htm")]
    if set(reviewed) != {r["file"][:-4] for r in articles}:
        raise ValueError("missing article decision")
    docs = []
    for r in articles:
        data = (directory / r["file"]).read_bytes()
        if sha(data) != r["sha256"] or r["status"] != 200:
            raise ValueError("article version")
        chunks, subject, published = parse(data)
        independent_html(data, chunks, subject, published)
        url = SITE + r["path"]
        origin = dict(
            origin=url,
            url=url,
            publisher=INDUSTRY,
            published_at=published,
            retrieved_at=r["received"],
            rights="CC BY 4.0",
            title=chunks[0][1],
            attribution=f"{INDUSTRY}. {chunks[0][1]}. {url} · https://creativecommons.org/licenses/by/4.0/ · "
            "Текст без иллюстраций и оформления, пробелы нормализованы.",
        )
        original = dict(
            ref="html/" + r["file"], sha256=r["sha256"], mime=r["mime"], size=r["size"]
        )
        item = make_doc(
            origin,
            original,
            "article-dom/1",
            chunks,
            "организация публикации",
            subject,
            group(subject),
            None,
            "B",
            ["navigation", "media", "layout", "source whitespace"],
        )
        doc = item["doc"]
        item["review"] = dict(
            method="manual_ai_full_text+lxml+html.parser",
            source_id=r["file"][:-4],
            body_name=group(subject).split("ооо")[-1]
            in group(" ".join(p[1] for p in chunks[1:])),
            title_subject=True,
            published_at=published,
            missing=["ИНН", "поля карточки 1С"],
        )
        for gap, ix, question, fields in reviewed[r["file"][:-4]]:
            if gap:
                reason, missing = fields
                add(
                    item,
                    question,
                    [0, *ix],
                    outcome="insufficient",
                    reason=reason,
                    missing=missing,
                )
                continue
            value, unit, mode, when = (fields + [""] * 3)[:4]
            if not any(value.casefold() in excerpt(doc, i).casefold() for i in ix):
                raise ValueError((r["file"], ix, "review mismatch"))
            number = NUMBER.get(value, value.replace(",", ".")) if unit else None
            add(
                item,
                question,
                [0, *ix],
                value=value,
                unit=unit or None,
                modality=mode or "actual",
                when=when or None,
                focus=value,
                number=number,
            )
        docs.append(item)
    families = sorted(set(d["family"] for d in docs), key=lambda s: sha(s.encode()))
    forced = {
        d["family"]
        for d in docs
        if d["review"]["source_id"] in {"2584928", "1339340", "1325353"}
    }
    for d in docs:
        d["split"] = (
            "dev"
            if d["family"] in forced or families.index(d["family"]) % 2 == 0
            else "closed"
        )
        for _, gold in d["jobs"]:
            gold["split"] = d["split"]
    return docs


if __name__ == "__main__":
    docs = industrial()
    print(Counter((d["split"], g["outcome"]) for d in docs for _, g in d["jobs"]))
