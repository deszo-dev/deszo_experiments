"""Private human review, append-only and separate from the sealed pilot."""

import argparse
import re
from urllib.parse import urlsplit

from capture import verify_capture, PINS
from live import stamp
from record import verify, publish
from common import KG, ROOT, PRIVATE, sha, read, require, create, digest, save, now
from fetch import sealed

DECISIONS = {"REJECT_INSUFFICIENT", "REQUEST_MORE", "CANDIDATE_EVIDENCE"}


def sheet(folder):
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
    return "\n".join(parts).encode()


def export(folder):
    verify_capture(folder)
    create(folder / "review.md", sheet(folder))


def context(folder):
    """Reconstruct the exact review sheet from the corpus sealed at collection time."""
    summary = verify_capture(folder)
    directory = read(KG / "status.json")["runs"]["B_live"]
    require(directory == "exp001-kg07-b-" + folder.name.split("-")[-1], "review parent")
    parent_folder = ROOT / "runs" / directory
    manifest = verify(parent_folder)
    require(
        manifest["run"] == folder.name
        and manifest["status"] == "PARTIAL_LIVE"
        and read(parent_folder / "collection.json") == summary
        and manifest["receipts"]["queue"] == summary["queue"]
        and summary["human_reviews"] == summary["admitted"] == 0
        and summary["proposals"] == 1,
        "unbound collection",
    )
    (p,) = read(folder / "proposals.json")
    shown = folder / "review.md"
    expected = sheet(folder)
    require(
        p["decision"] == "PENDING"
        and shown.is_file()
        and not shown.is_symlink()
        and shown.read_bytes() == expected,
        "review material drift",
    )
    binding = dict(
        parent_manifest=sha((parent_folder / "run.json").read_bytes()),
        proposal=p["id"],
        sheet_sha256=sha(expected),
    )
    return summary, manifest, binding


def receipt(binding, summary, decision, when):
    require(decision in DECISIONS, "explicit review required")
    require(
        stamp(summary["end"])
        <= stamp(when)
        <= stamp(now())
        < stamp(summary["retention"]),
        "outside review window",
    )
    row = dict(
        **binding,
        reviewer_role="experiment owner",
        decided_at=when,
        basis="explicit response to H11 review question in the active session",
        disposition=decision,
        admitted=False,
        retrospective_update=False,
    )
    return dict(id=digest(row), **row)


def record(folder, decision):
    summary, _, binding = context(folder)
    save(folder / "human-review.json", receipt(binding, summary, decision, now()))


def checked_receipt(folder, summary, binding):
    path = folder / "human-review.json"
    require(not path.is_symlink(), "invalid review path")
    if not path.exists():
        return None
    row = sealed(path, False)
    # Rebuild every field, including the content and parent hashes. An extra
    # key or a changed role is invalid even when a digest has been recomputed.
    expected = receipt(binding, summary, row["disposition"], row["decided_at"])
    require(row == expected, "review drift")
    return row


def redacted(parent_hash, row):
    return dict(
        parent_manifest=parent_hash,
        human_receipt=row["id"],
        human_disposition=row["disposition"],
        independent_human=1,
        admitted=0,
        retrospective_update=False,
        precision=None,
        recall=None,
        p1_revalidation_required=True,
    )


def check_public(parent_folder, manifest, public):
    parent = read(parent_folder / "run.json")
    require(
        manifest["status"] == "REVIEW_RECORDED"
        and manifest["inputs"]["parent_manifest"]
        == public["parent_manifest"]
        == sha((parent_folder / "run.json").read_bytes())
        and manifest["inputs"]["queue"] == parent["receipts"]["queue"]
        and manifest["candidate_set"] == parent["candidate_set"]
        and manifest["requirements"] == parent["requirements"]
        and manifest["receipts"]["owner_review"] == public["human_receipt"]
        and manifest["run"] == "review-" + public["human_receipt"][:12]
        and re.fullmatch("[a-f0-9]{64}", public["human_receipt"])
        and public["human_disposition"] in DECISIONS
        and public
        == redacted(
            public["parent_manifest"],
            dict(id=public["human_receipt"], disposition=public["human_disposition"]),
        ),
        "unbound human review",
    )


def check(folder, write=False):
    start = now()
    summary, parent, binding = context(folder)
    row = checked_receipt(folder, summary, binding)
    if not row:
        require(not write, "no human decision")
        print("PENDING", binding["sheet_sha256"])
        return
    result = redacted(binding["parent_manifest"], row)
    name = "review-" + row["id"][:12]
    destination = ROOT / "runs" / ("exp001-kg07-b-" + row["id"][:12])
    if write and not destination.exists():
        publish(
            "B",
            name,
            "REVIEW_RECORDED",
            start,
            dict(parent_manifest=binding["parent_manifest"], queue=summary["queue"]),
            {"review.json": result},
            paths=PINS + ["kg-07/harness/review.py"],
            candidate=parent["candidate_set"],
            requirements=parent["requirements"],
            receipts={"owner_review": row["id"]},
            decisions={"admitted": 0},
            cleanup="Private review expires with its original collection.",
        )
    if destination.exists():
        manifest = verify(destination)
        parent_folder = ROOT / "runs" / ("exp001-kg07-b-" + folder.name.split("-")[-1])
        check_public(parent_folder, manifest, read(destination / "review.json"))
        require(
            manifest["output_sha256"] == digest({"review.json": result}),
            "review package",
        )
        print(destination.name, "REVIEW_RECORDED")
    else:
        print("PRIVATE_REVIEW_RECORDED")
    print(row["disposition"], "No snapshot change.")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("run")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--owner-response", choices=sorted(DECISIONS))
    g.add_argument("--check", action="store_true")
    g.add_argument(
        "--publish",
        action="store_true",
        help="Write only a local redacted run supplement",
    )
    a = p.parse_args()
    require(re.fullmatch(r"live-[0-9a-f]{12}", a.run), "invalid corpus")
    folder = PRIVATE / a.run
    if a.owner_response:
        record(folder, a.owner_response)
    elif a.check or a.publish:
        check(folder, a.publish)
    else:
        export(folder)
