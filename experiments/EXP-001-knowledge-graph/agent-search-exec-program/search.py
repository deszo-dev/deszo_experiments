"""Run trusted Search AgentLib v1 programs against the local EXP v4 copy."""

import argparse
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
from uuid import UUID

HERE = Path(__file__).resolve().parent
PACKAGE = Path(os.environ.get("DESZO_SEARCH_PACKAGE", r"C:\my\agent-exec-search-test"))


def binding(config):
    with config.open("rb") as f:
        settings = tomllib.load(f)
    if (
        settings.get("endpoint") != "127.0.0.1:8080"
        or settings.get("search_version", "company-search/1") != "company-search/1"
    ):
        raise ValueError(
            "Expected the local EXP v4 Search v1 service on 127.0.0.1:8080"
        )
    # The runner checks both pins against Dataset and Catalog before compilation.
    try:
        epoch = UUID(str(settings.get("expected_epoch")))
        revision = UUID(str(settings.get("expected_revision")))
    except ValueError:
        raise ValueError(
            "Search requires expected_epoch and expected_revision UUIDs"
        ) from None
    return {"protocol_epoch": str(epoch), "data_revision": str(revision)}


def execute(program, input_file):
    config = PACKAGE / "config.toml"
    source = binding(config)
    source["program_sha256"] = hashlib.sha256(program.read_bytes()).hexdigest()
    command = [PACKAGE / "agent-exec-search.exe", "--config", config, "run", program]
    if input_file:
        command.extend(["--input", input_file])
    process = subprocess.run(command, stdout=subprocess.PIPE, check=False)
    try:
        result = json.loads(process.stdout)
    except ValueError:
        raise ValueError(
            f"No valid JSON from Search (exit {process.returncode})"
        ) from None
    if not isinstance(result, dict) or not isinstance(result.get("guest_stdout"), str):
        raise ValueError("Invalid Search response")
    if (
        process.returncode != 0
        or result.get("version") != "agent-exec/1.1"
        or result.get("status") != "complete"
        or "error" not in result
        or result["error"] is not None
        or result.get("compiler_exit_code") != 0
        or result.get("guest_exit_code") != 0
        or result.get("output_complete") is not True
    ):
        detail = result.get("guest_stderr") or result.get("compiler_stderr") or ""
        raise ValueError(
            f"Search failed ({process.returncode}) {result.get('error')} {detail}"
        )
    return source, result


def candidates(text, limit):
    rows = []
    seen = set()
    for key, inn, region, okved, revenue, name in csv.reader(
        io.StringIO(text), strict=True
    ):
        company_id = int(key)
        if not inn or inn in seen or (rows and company_id <= rows[-1]["company_id"]):
            raise ValueError("Missing/duplicate INN or unordered company IDs")
        seen.add(inn)
        rows.append(
            {
                "company_id": company_id,
                "inn": inn,
                "name": name or None,
                "region": int(region) if region else None,
                "okved": okved or None,
                "revenue_krub": int(revenue) if revenue else None,
            }
        )
    if len(rows) > limit + 1:
        raise ValueError("Unexpected row count")
    return {"has_more": len(rows) > limit, "companies": rows[:limit]}


def search(args):
    if args.action == "run":
        source, result = execute(args.program, args.input)
        return {**source, "execution": result}

    if args.region is not None and not 0 <= args.region <= 99:
        raise ValueError("Expected a region code in 0..99")
    if args.okved is not None and not re.fullmatch(
        r"[0-9]{2}(?:\.[0-9]{2})?(?:\.[0-9]{1,2})?", args.okved
    ):
        raise ValueError("Expected an OKVED prefix such as 25, 25.6 or 25.62")
    if args.action == "find" and not 1 <= args.limit <= 1000:
        raise ValueError("Use --limit 1..1000 for a candidate page")
    for bound in (args.after_id, args.through_id):
        if bound is not None and not 1 <= bound <= 2_147_483_647:
            raise ValueError("Company IDs must be positive 32-bit signed integers")
    if (
        args.after_id is not None
        and args.through_id is not None
        and args.after_id >= args.through_id
    ):
        raise ValueError("Expected --after-id < --through-id")
    # Look ahead one row so a short list never masquerades as a full selection.
    size = args.limit + 1 if args.action == "find" else 0
    values = [
        args.region,
        args.okved,
        args.year,
        args.min_revenue_krub,
        args.after_id,
        args.through_id,
        size,
    ]
    work = HERE.parent / "runs" / "local"
    work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        path = Path(tmp) / "query.txt"
        path.write_text(
            " ".join("-" if x is None else str(x) for x in values), encoding="ascii"
        )
        source, result = execute(HERE / "companies.rs", path)
    text = result["guest_stdout"]
    data = {"count": int(text)} if size == 0 else candidates(text, args.limit)
    return {**source, "query": vars(args), **data}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for mode in ("find", "count"):
        query = commands.add_parser(mode)
        query.add_argument("--region", type=int)
        query.add_argument("--okved", help="Effective main OKVED prefix")
        query.add_argument("--year", type=int, choices=range(2021, 2026), default=2025)
        query.add_argument(
            "--min-revenue-krub", type=int, help="Inclusive, thousands of RUB"
        )
        query.add_argument(
            "--after-id", type=int, help="Exclusive CompanyId lower bound"
        )
        query.add_argument(
            "--through-id", type=int, help="Inclusive CompanyId upper bound"
        )
        if mode == "find":
            query.add_argument("--limit", type=int, default=10)
    run = commands.add_parser("run", help="Run a trusted single-file Rust program")
    run.add_argument("program", type=Path)
    run.add_argument("--input", type=Path)
    args = parser.parse_args()
    try:
        answer = search(args)
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, f"{error}\n")
    sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps(answer, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
