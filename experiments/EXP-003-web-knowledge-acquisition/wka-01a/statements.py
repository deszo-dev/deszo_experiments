"""Qualify factual projections. The answer key is not read from the public QA set."""

from collections import Counter
from decimal import Decimal
import re

from financial import pdf, raw, norm, ROOT as AI360
from records import BASE, add, get, group, make_doc, sha


def parse_values(bank, s):
    parts = s.split()
    if bank == "sber":
        if len(parts) != 4:
            raise ValueError("unexpected billions")
        return ["".join(p).replace(",", ".") for p in (parts[:2], parts[2:])]
    if bank == "domrf" and len(parts) == 5 and len(parts[0]) == 2:
        parts.pop(
            0
        )  # Note reference in the capital row, checked against balance and PDF
    if len(parts) not in (4, 5, 6):
        raise ValueError("unexpected millions")
    pivot = 3 if len(parts) > 4 else 2
    return ["".join(parts[:pivot]), "".join(parts[pivot:])]


def numeric(s):
    return re.sub(r"\s+", "", s).replace(",", ".")


def confirm_digital(data, decision, values, bank, year, half):
    with pdf.PdfDocument(data) as d:
        cover = d[0].get_textpage().get_text_bounded()
        text = d[decision["page"] - 1].get_textpage().get_text_bounded()
    if norm(decision["name_token"]) not in norm(cover) or "консолидирован" not in norm(
        text
    ):
        raise ValueError("issuer or reporting scope")
    if "финансовомположении" not in norm(text):
        raise ValueError("wrong statement")
    tokens = ["июня" if half else "декабря", year, "декабря", str(int(year) - 1)]
    if any(tok not in norm(text) for tok in tokens) or not any(
        u in norm(text)
        for u in (["миллиард"] if bank == "sber" else ["миллион", "млн"])
    ):
        raise ValueError("period or unit")
    # PDFium preserves the row order of these totals. Compare with the geometric parser.
    rows = [numeric(r.lower()) for r in text.splitlines()]
    for i, pattern in enumerate(["актив", "обязательств", "собствен|капитал"]):
        if not any(
            re.match(r"(итого|всего)(" + pattern + ")", x)
            and x.endswith("".join(values[2 * i : 2 * i + 2]))
            for x in rows
        ):
            raise ValueError("PDFium disagrees on total " + str(i))


def tables(source=BASE):
    audit = get(source / "complete/inventory.json")
    reviews = get(source / "issuers.json")
    scans = {}
    for row in (source / "scan-review.tsv").read_text("utf8").splitlines():
        key, *fields = row.split()
        scans[key] = ([int(n) for n in fields[:3]], fields[3:])
    pdf_docs = []
    excluded = {}
    for key, info in sorted(audit["files"].items()):
        bank, year, period = key.split("_")
        if key in reviews["exclude"]:
            excluded[key] = reviews["exclude"][key]
            continue
        half = period == "6m"
        issuer = reviews["entities"][bank]
        draft = get(source / "draft" / (key + ".json"))
        page = draft["page"]
        data = raw(info["path"])
        if sha(data) != info["sha256"] or not 1 <= page <= info["pages"]:
            raise ValueError("wrong PDF")
        if key in scans:
            tops, values = scans[key]
            verify = "windows-ocr+Poppler/visual-AI"
        else:
            rows = draft["rows"]
            selected = [rows[0], rows[1], rows[-2]]
            tops = [r["top"] for r in selected]
            values = [v for row in selected for v in parse_values(bank, row["raw"])]
            try:
                confirm_digital(
                    data,
                    dict(page=page, name_token=issuer["token"]),
                    values,
                    bank,
                    year,
                    half,
                )
            except ValueError as error:
                raise ValueError(key, *error.args) from error
            verify = "pdfplumber+PDFium"
        if len(values) != 6 or any(
            Decimal(values[c]) != Decimal(values[c + 2]) + Decimal(values[c + 4])
            for c in range(2)
        ):
            raise ValueError("unbalanced table " + key)
        dates = [year + ("-06-30" if half else "-12-31"), str(int(year) - 1) + "-12-31"]
        flags = [" (неаудированные данные)" if half else "", ""]
        if key in reviews["restated"]:
            flags[1] = " (пересмотрено)"
        scope = "консолидированные данные" + (
            " · изменённая редакция" if key in reviews["revised"] else ""
        )
        company, unit = issuer["company"], issuer["unit"]
        width, height = draft["size"]

        def region(start, end, pg=page, **extra):
            return dict(page=pg, area=[0, start, width, min(height, end)], **extra)

        chunks = [
            (
                "heading",
                company,
                region(0, 210 if key in scans else height, page if key in scans else 1),
            ),
            ("heading", "Отчёт о финансовом положении · " + scope, region(0, 210)),
            ("unit", unit, region(0, 210)),
        ]
        for c, date in enumerate(dates):
            chunks.append(("header", date + flags[c], region(0, 210, column=c + 1)))
        for i, name in enumerate(issuer["labels"]):
            bounds = (tops[i] - 14, tops[i] + 22)
            chunks.append(("row", name, region(*bounds, row=i + 1)))
            for c in range(2):
                chunks.append(
                    (
                        "cell",
                        values[2 * i + c].replace(".", ","),
                        region(
                            *bounds,
                            row=i + 1,
                            column=c + 1,
                            header=f"b{3 + c}",
                            row_header=f"b{5 + 3 * i}",
                            unit="b2",
                        ),
                    )
                )
        url = AI360 + info["path"]
        origin = dict(
            origin=url,
            url=url,
            publisher=company,
            published_at=None,
            retrieved_at=reviews["acquisition_end"],
            time_basis="batch completed UTC, file time unknown",
            rights="facts-only; no PDF, Markdown or upstream QA in model inputs",
            attribution=f"{company} · {dates[0]} · AI360 Financial QA · {url} · фактические итоги",
        )
        original = dict(
            ref="git:" + info["git_blob"],
            sha256=info["sha256"],
            mime="application/pdf",
            size=info["size"],
        )
        item = make_doc(
            origin,
            original,
            "balance-facts/1",
            chunks,
            "группа по консолидированной отчётности",
            "Группа " + company,
            group(company),
            issuer["split"],
            "A",
            [
                "partial statement",
                "two date columns only",
                "normalized numbers, dates and labels",
                "no narrative or other rows",
                "layout omitted",
            ],
        )
        item["review"] = dict(
            method=verify,
            source_id=key,
            table_page=page,
            observations=6,
            source_questions=False,
            correction=reviews["notes"].get(key),
            balance_both=True,
            dates=dates,
            issuer_from_title=True,
        )
        for i, concept in enumerate(("активов", "обязательств", "капитала")):
            for c, date in enumerate(dates):
                value = values[2 * i + c]
                context = [0, 1, 2, 3 + c, 5 + 3 * i, 6 + 3 * i + c]
                question = f"Какова общая сумма {concept} группы на {date} в представленной редакции"
                fact = add(
                    item,
                    question,
                    context,
                    value=value,
                    number=value,
                    unit=unit,
                    when=date,
                    relation="итог " + concept,
                    scope=scope + flags[c],
                )
                if i or c:
                    continue
                # Alternate challenge truth by a deterministic ID bit. Never label an absent year false.
                false = int(fact[:2], 16) % 2 == 0
                proposed = str(Decimal(value) + 1) if false else value
                add(
                    item,
                    f"Верно ли, что на {date} активы группы равны {proposed} {unit} по этой редакции",
                    context,
                    value=proposed,
                    unit=unit,
                    number=proposed,
                    when=date,
                    relation="итог активов",
                    scope=scope,
                    parent=fact,
                    challenge=dict(kind="value", actual=value),
                    reason="value_check",
                    outcome="refuted" if false else "supported",
                )
                variant = int(fact[2:4], 16) % 3
                question, reason, missing = [
                    (
                        f"Какова сумма активов на {date} у головной организации без дочерних обществ",
                        "group",
                        "Показаны только консолидированные итоги",
                    ),
                    (
                        "Какова сумма активов этой группы на 16 декабря 2026 года",
                        "time",
                        "Нет наблюдения на дату среза",
                    ),
                    (
                        f"Каков размер активов одноимённой организации другой страны на {date}",
                        "entity",
                        "Другой субъект не идентифицирован и не представлен",
                    ),
                ][variant]
                add(
                    item,
                    question,
                    [0, 1, 3, 4, 5],
                    parent=fact,
                    reason=reason,
                    missing=missing,
                    outcome="insufficient",
                    challenge=dict(kind=reason),
                )
        pdf_docs.append(item)
    return pdf_docs, excluded


if __name__ == "__main__":
    docs, omitted = tables()
    print(
        len(docs),
        Counter(omitted.values()),
        Counter((d["split"], g["outcome"]) for d in docs for _, g in d["jobs"]),
    )
