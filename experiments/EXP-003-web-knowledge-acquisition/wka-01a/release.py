"""Offline assembly and replay. No network, shell, API credentials or model calls."""

import argparse
import csv
import io
import itertools
import os
import re
import secrets
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

from jsonschema import Draft202012Validator
from records import BASE, VERSION, DIR, dump, get, put, sha
from bundle import check, validate_one, write_pair, summary, qualify

SCHEMA = get(DIR / "schema.json")
Draft202012Validator.check_schema(SCHEMA)
VALIDATE = Draft202012Validator(SCHEMA).validate
FORMATS = {"A": "PDF", "B": "HTML"}
SOURCE = {"A": "AI360", "B": "PPT-RT"}
PUBLIC = DIR.parent / "reports" / "WKA-01A.csv"


def disconnected(event, args):
    if event.startswith(("socket.", "http.client.", "urllib.")):
        raise PermissionError("offline audit")
    if event == "subprocess.Popen":
        cmd = args[1] if isinstance(args[1], str) else subprocess.list2cmdline(args[1])
        git = subprocess.list2cmdline(["git", "-C", str(BASE / "upstream.git"), "show"])
        allowed_file = re.fullmatch(
            re.escape(git)
            + r" [a-f0-9]{40}:data/(?:(raw|parsed)/[a-z0-9]+/[0-9]{4}/[a-z0-9_]+\.(pdf|md)|dataset\.jsonl)",
            cmd,
        )
        permitted = (allowed_file and args[3]["GIT_ALLOW_PROTOCOL"] == "file") or (
            cmd
            == subprocess.list2cmdline(
                [sys.executable, "-I", "-B", "-S", str(DIR / "reader.py")]
            )
        )
        if not permitted:
            raise PermissionError("offline command")


def files(path):
    entries = {}
    for p in path.rglob("*"):
        check(
            not p.is_symlink()
            and not (getattr(p.stat(), "st_file_attributes", 0) & 1024),
            "link",
        )
        if p.is_file() and p != path / "manifest.json" and p != path / "seal.sha256":
            entries[p.relative_to(path).as_posix()] = sha(p.read_bytes())
    return entries


def probe(paths, marker):
    with tempfile.TemporaryDirectory(dir=BASE) as scratch:
        # Each stream carries one document. No inherited model clients, file paths or other tasks.
        for path in paths:
            data = path.read_bytes()
            cmd = [sys.executable, "-I", "-B", "-S", str(DIR / "reader.py")]
            env = {
                k: v
                for k, v in os.environ.items()
                if k.upper() in {"SYSTEMROOT", "WINDIR", "LANG"}
            }
            result = subprocess.run(
                cmd,
                check=True,
                input=data,
                capture_output=True,
                timeout=10,
                cwd=scratch,
                env=env,
            )
            check(
                result.stdout.strip() == dump([sha(data)]) and not result.stderr,
                "reader",
            )
            check(
                marker.encode() not in data + result.stdout + result.stderr, "sentinel"
            )
            check(not list(Path(scratch).iterdir()), "reader wrote files")


def safety(record):
    d, review = record["doc"], record["review"]
    check(
        d["source"]["rights"].startswith(
            "facts-only" if record["format"] == "A" else "CC BY 4.0"
        ),
        "scope",
    )
    check(
        d["source"]["published_at"] is None
        or d["source"]["published_at"] <= "2026-12-16",
        "future document",
    )
    check(
        review["source_id"] not in {"2584928", "1339340", "1325353"}
        or record["split"] == "dev",
        "seen",
    )
    cross = review.get("crosscheck")
    if cross:
        check(
            all(cross[k] for k in ["subject", "value", "time", "outcome"])
            or cross.get("resolution", {}).get("status") == "verified",
            "disagreement",
        )
    if record["format"] == "A":
        check(cross and review["balance_both"], "unverified table")
        lines = d["representation"]["text"].splitlines()
        check(len(lines) == 14, "table shape")
        for i in (6, 7):
            check(
                Decimal(lines[i].replace(",", "."))
                == sum(Decimal(lines[i + k].replace(",", ".")) for k in (3, 6)),
                "balance",
            )
    else:
        check(review["body_name"] or cross, "body/title discrepancy")
    for g in record["gold"]:
        check(g["complete_for"] == "requirement_only", "coverage")


def proof_check(records):
    result = summary(records)
    ids = [g["id"] for r in records for g in r["gold"]]
    check(len(ids) == len(set(ids)), "duplicate task")
    for fmt, side in itertools.product("AB", ("dev", "closed")):
        seq = sorted(
            [r for r in records if r["format"] == fmt and r["split"] == side],
            key=lambda r: sha(r["doc"]["document_id"].encode()),
        )
        for r in seq[:2]:
            check(r["review"]["crosscheck"]["sample"], "missing sample")
    return result


def aggregates(records, journal):
    out = io.StringIO(newline="")
    columns = [
        "source",
        "format",
        "split",
        "category",
        "outcome",
        "reason",
        "documents",
        "groups",
        "tasks",
        "evidence_links",
    ]
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(columns)
    keyed = {}
    for r in records:
        for g in r["gold"]:
            key = (
                SOURCE[r["format"]],
                FORMATS[r["format"]],
                r["split"],
                g["category"] + "_" + g["origin"],
                g["outcome"],
                g["reason"] or "direct",
            )
            docs, groups, counts = keyed.setdefault(key, (set(), set(), Counter()))
            docs.add(r["doc"]["document_id"])
            groups.add(r["family"])
            counts["tasks"] += 1
            counts["links"] += len(g["evidence"])
    for key, (docs, groups, counts) in sorted(keyed.items()):
        writer.writerow(
            [*key, len(docs), len(groups), counts["tasks"], counts["links"]]
        )
    rows = journal["rows"].values()
    for (split, kind), n in sorted(
        Counter((r["split"], r["kind"]) for r in rows).items()
    ):
        writer.writerow(
            [
                "AI360",
                "PDF",
                split,
                "source_" + kind,
                "excluded",
                "public_qa_rights_unverified",
                "",
                "",
                n,
                "",
            ]
        )
    for reason, count in sorted(Counter(journal["exclusions"].values()).items()):
        writer.writerow(
            [
                "AI360",
                "PDF",
                "upstream",
                "document",
                "excluded",
                reason,
                count,
                "",
                "",
                "",
            ]
        )
    for condition, n in journal["access"].items():
        writer.writerow(
            ["1C", "HTML", "upstream", "access", "excluded", condition, n, "", "", ""]
        )
    return out.getvalue().encode()


def build(path):
    from statements import tables
    from crosscheck import secondary
    from industry import industrial

    freeze = get(BASE / "protocol.json")
    check(
        sha((DIR / "PROTOCOL.md").read_bytes()) == freeze["sha256"], "protocol changed"
    )
    docs, omitted = tables()
    docs.extend(industrial())
    secondary(docs)
    marker = "CONTROL_" + secrets.token_hex(24)
    path.mkdir(parents=True, exist_ok=False)
    records = [write_pair(path, d, marker) for d in docs]
    for record in records:
        safety(record)
    result = proof_check(records)
    journal = get(BASE / "complete/inventory.json")
    journal.update(
        exclusions=omitted,
        access={"catalog_http_429": 1, "example_http_429": 1},
        protocol=freeze,
        sources=get(BASE / "issuers.json"),
        html_receipts=(BASE / "html/ledger.jsonl").read_text("utf8").splitlines(),
        events=get(BASE / "actions.json"),
    )
    put(path / "journal.json", journal)
    put(path / "canary.json", {"private": marker})
    put(
        path / "attribution.json",
        {r["doc"]["document_id"]: r["doc"]["source"]["attribution"] for r in records},
    )
    manifest = dict(
        version=VERSION,
        release=path.name,
        frozen=datetime.now(timezone.utc).isoformat(),
        fields=result,
        use="local restricted representation only",
        state=qualify(result),
        entries=files(path),
    )
    put(path / "manifest.json", manifest)
    with (path / "seal.sha256").open("x", encoding="ascii", newline="\n") as f:
        print(sha((path / "manifest.json").read_bytes()), file=f)


def rebuild(path):
    """Reassemble from private drafts and original versions, without overwriting the release."""
    from financial import raw, REV

    journal = get(path / "journal.json")
    check(
        journal["rev"] == REV
        and journal["questions_sha"] == sha(raw("data/dataset.jsonl")),
        "upstream QA",
    )
    for source in journal["files"].values():
        check(
            sha(raw(source["path"])) == source["sha256"]
            and sha(raw(source["parsed"])) == source["parsed_sha"],
            "upstream material",
        )
    with tempfile.TemporaryDirectory(dir=BASE) as scratch:
        other = Path(scratch) / "trial"
        build(other)
        check(
            {k: v for k, v in files(other).items() if k != "canary.json"}
            == {k: v for k, v in files(path).items() if k != "canary.json"},
            "reconstruction",
        )
    print("Restored all projections and decisions from the frozen preparation files.")


def replay(path, *, export=False):
    check(path.is_dir() and not path.is_symlink(), "root")
    mf = get(path / "manifest.json")
    check(
        sha((path / "manifest.json").read_bytes())
        == (path / "seal.sha256").read_text("ascii").strip(),
        "broken seal",
    )
    entries = files(path)
    check(
        mf["version"] == VERSION
        and entries == mf["entries"]
        and mf["release"] == path.name,
        "package identity",
    )
    journal = get(path / "journal.json")
    check(
        sha((DIR / "PROTOCOL.md").read_bytes()) == journal["protocol"]["sha256"],
        "protocol hash",
    )
    marker = get(path / "canary.json")["private"]
    credits = get(path / "attribution.json")
    paths, records = [], []
    for evaluator in sorted((path / "evaluator").glob("*.json")):
        record = get(evaluator)
        VALIDATE(record)
        doc = record["doc"]
        inp = path / "input" / record["split"] / evaluator.name
        check(
            re.fullmatch("[0-9a-f]{24}.json", inp.name)
            and inp.stem == doc["document_id"],
            "diagnostic filename",
        )
        check(credits[inp.stem] == doc["source"]["attribution"], "missing credit")
        envelope = get(inp)
        VALIDATE(envelope)
        validate_one(envelope, record, marker)
        safety(record)
        original = doc["original"]
        if record["format"] == "B":
            key = record["review"]["source_id"]
            check(
                re.fullmatch(r"\d+", key) and original["ref"] == f"html/{key}.htm",
                "article",
            )
            data = (BASE / original["ref"]).read_bytes()
        else:
            from financial import raw

            origin = journal["files"][record["review"]["source_id"]]
            check(original["ref"] == "git:" + origin["git_blob"], "source object")
            data = raw(origin["path"])
        check(
            sha(data) == original["sha256"] and len(data) == original["size"],
            "source version",
        )
        records.append(record)
        paths.append(inp)
    check(
        len(credits) == len(records)
        and set(paths) == {f for f in (path / "input").rglob("*") if f.is_file()},
        "exposed files",
    )
    check(len(entries) == 2 * len(records) + 3, "unexpected files")
    results = proof_check(records)
    check(results == mf["fields"] and qualify(results) == mf["state"], "metrics")
    probe(paths, marker)
    payload = aggregates(records, journal)
    check(marker.encode() not in payload + dump(results), "log leak")
    if export:
        with PUBLIC.open("xb") as file:
            file.write(payload)
    else:
        check(payload == PUBLIC.read_bytes(), "CSV discrepancy")
    print(mf["release"], mf["state"], results)
    print(
        "Evidence links",
        sum(len(g["evidence"]) for r in records for g in r["gold"]),
        "probes",
        len(paths),
    )
    return records


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release", type=str, help="ID under .local/wka-01a/releases")
    parser.add_argument(
        "--new", action="store_true", help="new immutable private release and CSV"
    )
    parser.add_argument(
        "--rebuild-check",
        action="store_true",
        help="also compare the frozen inputs with a temporary offline build",
    )
    args = parser.parse_args()
    check(re.fullmatch(r"[a-z][a-z0-9-]{2,60}", args.release), "invalid release name")
    sys.addaudithook(disconnected)
    target = BASE / "releases" / args.release
    if args.new:
        build(target)
    replay(target, export=args.new)
    if args.rebuild_check:
        rebuild(target)
