"""Secondary technical checks. Reference material is kept outside model input."""

import re
from collections import Counter
from bs4 import BeautifulSoup
from financial import raw, norm
from records import sha, get, BASE


def digits(value):
    return re.sub(r"\D", "", value)


def mineru(markdown):
    candidates = []
    for t in re.finditer(r"<table\b.*?</table>", markdown, re.S | re.I):
        if not re.search("итогоактив|всегоактив", norm(re.sub("<.*?>", "", t[0]))):
            continue
        doc = BeautifulSoup(t[0], "lxml")
        groups = {}
        header = ""
        for row in doc.select("tr"):
            cells = [c.get_text(strip=True) for c in row.find_all(["th", "td"])]
            if not cells:
                continue
            text = norm(cells[0])
            matched = re.fullmatch(
                r"(?:итого|всего)(актив\w*|обязательств[а]?|капитал[а]?|собственн\w*средств[а]?)",
                text,
            )
            if matched:
                label = matched[1]
                idx = (
                    0
                    if label.startswith("актив")
                    else 1
                    if label.startswith("обязател")
                    else 2
                )
                if idx in groups:
                    continue
                groups[idx] = "".join(digits(c) for c in cells[1:] if "%" not in c)
            elif not groups:
                header += " ".join(cells) + " "
        if len(groups) == 3:
            candidates.append(
                (groups, header, markdown[max(0, t.start() - 700) : t.start()])
            )
    return candidates


def review_a(item, manifest, profiles):
    key = item["review"]["source_id"]
    md = raw(manifest["files"][key]["parsed"])
    if sha(md) != manifest["files"][key]["parsed_sha"]:
        raise ValueError("wrong Markdown")
    source = md.decode()
    parsed = mineru(source)
    positives = [g["assertion"] for _, g in item["jobs"] if g["category"] == "A"]
    issuer = profiles["entities"][key.split("_")[0]]
    subject = norm(issuer["token"]) in norm(source[:15000])
    date = sorted({a["time"] for a in positives}, reverse=True)
    matches = []
    for totals, header, _ in parsed:
        values = [
            totals[i].endswith(
                digits(positives[2 * i]["value"])
                + digits(positives[2 * i + 1]["value"])
            )
            for i in range(3)
        ]
        years = all(v[:4] in header for v in date)
        matches.append((sum(values), years))
    score, period = max(matches, default=(0, False))
    return dict(
        method="MinerU existing tables / separate HTML parser",
        subject=subject,
        value=score == 3,
        row_pairs=score,
        time=period,
        outcome=score == 3 and period and subject,
        sample=False,
    )


def check_b(item, second):
    # The separate sheet is keyed by source and contains answers in the order of the six requirements.
    sid = item["review"]["source_id"]
    tests = second[sid]
    observed = [
        g["assertion"]["value"].casefold() if g["assertion"] else "?"
        for _, g in item["jobs"]
    ]
    if len(tests["values"]) != len(observed):
        raise ValueError("incomplete sheet")
    return dict(
        method=tests["method"],
        subject=tests["subject"] == item["subject"],
        value=observed == [a.casefold() for a in tests["values"]],
        time=tests["published"] == item["doc"]["source"]["published_at"]
        and tests["event_time"]
        == [
            g["assertion"]["time"]
            for _, g in item["jobs"]
            if g["assertion"] and g["assertion"]["time"]
        ],
        outcome=[a == "?" for a in tests["values"]] == [a == "?" for a in observed],
        sample=False,
    )


def secondary(docs, source=BASE):
    mandatory = set()
    for part in "AB":
        for split in ("dev", "closed"):
            candidates = sorted(
                [d for d in docs if d["format"] == part and d["split"] == split],
                key=lambda d: sha(d["doc"]["document_id"].encode()),
            )
            mandatory.update(d["review"]["source_id"] for d in candidates[:2])
    manifest = get(source / "complete/inventory.json")
    profiles = get(source / "issuers.json")
    extra = get(source / "second-b.json")
    for d in docs:
        sid = d["review"]["source_id"]
        if d["format"] == "A":
            check = review_a(d, manifest, profiles)
        elif sid in extra:
            check = check_b(d, extra)
        else:
            if sid in mandatory or not d["review"]["body_name"]:
                raise ValueError("missing secondary check " + sid)
            continue
        check["sample"] = sid in mandatory
        d["review"]["crosscheck"] = check
        if not all(check[f] for f in ("subject", "time", "outcome", "value")):
            resolution = get(source / "decisions.json").get(sid)
            if not resolution or resolution["status"] != "verified":
                raise ValueError("unresolved discrepancy")
            check["resolution"] = resolution
    return Counter(d["format"] for d in docs if "crosscheck" in d["review"])
