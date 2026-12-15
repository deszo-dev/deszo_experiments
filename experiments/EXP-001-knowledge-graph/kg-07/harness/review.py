"""Private human review, append-only and separate from the sealed pilot."""

import argparse
import re
from urllib.parse import urlsplit

from capture import verify_capture
from common import PRIVATE, read, require, create, digest, save, now
from fetch import sealed

DECISIONS = {"REJECT_INSUFFICIENT", "REQUEST_MORE", "CANDIDATE_EVIDENCE"}


def export(folder):
    verify_capture(folder)
    rows = read(folder / "proposals.json")
    parts = [
        "# KG-07B · Закрытый лист проверки H11",
        "",
        "Проверка на 15 декабря 2026 года. Это локальный материал. Не выкладывайте его в Git.",
        "Оцените по отдельности принадлежность юрлицу, источник и фрагмент, фактическое применение, полярность, производственное подразделение и давность до 90 дней.",
        "Дата загрузки показывает время получения страницы. Утверждение требует отдельной даты наблюдения.",
        "",
    ]
    for p in rows:
        receipts = [sealed(f) for f in folder.glob("active-fetch-*.response")]
        (doc,) = [x for x in receipts if x["id"] == p["document_id"]]
        (key,) = [
            f
            for f in folder.glob("active-fetch-*.request")
            if read(f)["id"] == doc["request_id"]
        ]
        request = read(key)
        discovery = read(folder / f"active-search-{request['cohort']:03}.request")
        name = discovery["query"].removesuffix(" " + discovery["term"])
        basis = [
            v
            for v in receipts
            if v["identity_marker"] and urlsplit(v["url"]).hostname == p["origin"]
        ]
        require(len(basis) == 1, "identity ambiguity")
        fragment = (folder / doc["local_bytes"]).read_text(encoding="utf-8")
        parts += [
            "## " + p["id"][:12],
            "",
            name,
            "",
            "Исследуемое утверждение предполагает фактическое использование оборудования с ЧПУ этим юридическим лицом в производстве.",
            "",
            "~~~text",
            fragment,
            "~~~",
            "",
            "Страница источника — " + doc["url"],
            "",
            "Сопоставление юридического лица на отдельной странице по реквизитам — "
            + basis[0]["url"],
            "",
            "Дата получения — "
            + doc["fetched_at"]
            + ". В этом фрагменте нет даты наблюдения и идентификатора юрлица.",
            "",
            "Ссылка на исходную квитанцию — " + key.with_suffix(".response").name + ".",
            "",
            "Решение рецензента сохраняется отдельно. Любое утверждение о факте потребует повторной валидации доказательства по P1.",
            "",
        ]
    create(folder / "review.md", "\n".join(parts).encode())


def record(folder, decision):
    verify_capture(folder)
    (proposal,) = read(folder / "proposals.json")
    require(
        decision in DECISIONS and (folder / "review.md").exists(),
        "explicit review required",
    )
    row = dict(
        proposal=proposal["id"],
        reviewer_role="experiment owner",
        decided_at=now(),
        basis="explicit response to H11 review question in the active session",
        disposition=decision,
        admitted=False,
        retrospective_update=False,
    )
    save(folder / "human-review.json", dict(id=digest(row), **row))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("run")
    p.add_argument("--owner-response", choices=sorted(DECISIONS))
    a = p.parse_args()
    require(re.fullmatch(r"live-[0-9a-f]{12}", a.run), "invalid corpus")
    folder = PRIVATE / a.run
    if a.owner_response:
        record(folder, a.owner_response)
    else:
        export(folder)
