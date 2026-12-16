"""Offline inventory of a local, pinned AI360 checkout. No upstream code execution."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import time
from contextlib import closing
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import pypdfium2 as pdf

BASE = Path(__file__).resolve().parents[1] / ".local/wka-01a"
REPO = BASE / "upstream.git"
REV = "bcfe01f95492357e2f43cfe7b5d431d7a533de42"
ROOT = "https://github.com/ai360-financial-qa/ai360-financial-qa/blob/" + REV + "/"
TOTAL = re.compile(
    r"(итого|всего|итог|итoгo|активы\s*[,–-]?\s*всего|всегo).{0,25}(актив|обязател|капитал|собствен)",
    re.I,
)
CATEGORIES = {"annual", "6m"}


def git(*args):
    return subprocess.check_output(
        ["git", "-C", str(REPO), *args],
        env=dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="file"),
    )


def sha(b):
    return hashlib.sha256(b).hexdigest()


def raw(path):
    return git("show", REV + ":" + path)


def norm(s):
    return re.sub(r"[^а-яa-z0-9]", "", s.casefold().replace("ё", "е"))


def inspect_pdf(data, refs):
    hints, votes = {}, {}
    with pdf.PdfDocument(data) as doc:
        count = len(doc)
        indices = set(range(1, min(count, 24) + 1))
        indices.update(p for _, pages in refs for p in pages if 1 <= p <= count)
        pages = {}
        for n in sorted(indices):
            with closing(doc[n - 1]) as page:
                text = page.get_textpage().get_text_bounded()
                pages[n] = norm(text)
                if n <= 24:
                    totals = [
                        " ".join(t.split())
                        for t in text.splitlines()
                        if TOTAL.search(t)
                    ]
                    hints[n] = dict(
                        chars=len(pages[n]),
                        totals=len(totals),
                        ru=len(re.findall("[А-Яа-я]", text)),
                        table="финансовомположении" in pages[n],
                    )
        for row, nums in refs:
            # Surface co-occurrence is a diagnostic, never a semantic label.
            valid = bool(nums) and all(type(n) is int and 1 <= n <= count for n in nums)
            answer = norm(row["gold_answer"])
            candidates = [n for n in nums if answer and answer in pages.get(n, "")]
            votes[row["question_id"]] = dict(
                pages=nums,
                physical_in_bounds=valid,
                text_available=valid and all(len(pages[n]) >= 30 for n in nums),
                exact_after_fold=candidates,
            )
        return count, hints, votes


def inventory(folder):
    start = time.monotonic()
    folder.mkdir(exist_ok=True, parents=True)
    tree = git(
        "ls-tree", "-r", REV, "--", "data/raw", "data/parsed", "data/dataset.jsonl"
    ).decode()
    paths = {line.split("\t")[1]: line.split()[2] for line in tree.splitlines()}
    pdfs = {
        p[9:-4].replace("/", "_"): p
        for p in paths
        if p.startswith("data/raw/") and p.endswith(".pdf")
    }
    mds = {
        p[12:-10].replace("/", "_"): p
        for p in paths
        if p.startswith("data/parsed/") and p.endswith("_parsed.md")
    }
    questions = raw("data/dataset.jsonl")
    rows = [json.loads(line) for line in questions.splitlines()]
    ids = [row["question_id"] for row in rows]
    if len(set(ids)) != len(rows) or len(pdfs) + len(mds) + 1 != len(paths):
        raise ValueError("duplicate IDs or unexpected file")
    checks = {}
    for row in rows:
        links = row["gold_evidence"]
        if not links or len(set(e["doc_id"] for e in links)) != len(links):
            raise ValueError("empty or duplicate document")
        kind = (
            "multi_doc"
            if len(links) > 1
            else "one_page"
            if len(links[0]["pages"]) == 1
            else "multi_page"
        )
        checks[row["question_id"]] = dict(
            split=row["split"],
            kind=kind,
            references={},
            decision="excluded",
            reason="public_qa_rights_unverified",
        )
    used = {e["doc_id"] for row in rows for e in row["gold_evidence"]}
    if (used - pdfs.keys()) or mds.keys() != pdfs.keys():
        raise ValueError("unmatched document ID")
    files = {}
    for key, path in sorted(pdfs.items()):
        refs = [
            (row, e["pages"])
            for row in rows
            for e in row["gold_evidence"]
            if e["doc_id"] == key
        ]
        cache = folder / (key + ".json")
        if cache.exists():
            result = json.loads(cache.read_text("utf8"))
            if result["git_blob"] != paths[path] or result["questions_sha"] != sha(
                questions
            ):
                raise ValueError("wrong cache")
        else:
            data, md = raw(path), raw(mds[key])
            if not data.startswith(b"%PDF-") or not md.decode("utf-8").strip():
                raise ValueError("payload")
            count, hints, votes = inspect_pdf(data, refs)
            result = dict(
                path=path,
                git_blob=paths[path],
                sha256=sha(data),
                size=len(data),
                pages=count,
                parsed=mds[key],
                parsed_sha=sha(md),
                parsed_size=len(md),
                questions_sha=sha(questions),
                markers=hints,
                references=votes,
                inspected=datetime.now(timezone.utc).isoformat(),
            )
            cache.write_text(json.dumps(result, sort_keys=True), encoding="utf8")
        files[key] = {
            k: v for k, v in result.items() if k not in ("markers", "references")
        }
        for qid, link in result["references"].items():
            checks[qid]["references"][key] = link
        print(
            key,
            result["pages"],
            [n for n, h in result["markers"].items() if h["totals"] >= 2],
            flush=True,
        )
    for row in rows:
        if len(row["gold_evidence"]) != len(checks[row["question_id"]]["references"]):
            raise ValueError("reference loss")
    record = dict(
        rev=REV,
        questions_sha=sha(questions),
        files=files,
        unused=sorted(pdfs.keys() - used),
        rows=checks,
        seconds=round(time.monotonic() - start, 3),
    )
    (folder / "inventory.json").write_text(
        json.dumps(record, sort_keys=True), encoding="utf8"
    )
    print(
        len(files),
        record["unused"],
        Counter((r["split"], r["kind"]) for r in checks.values()),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--folder", default=BASE / "scan", type=Path)
    inventory(parser.parse_args().folder)
