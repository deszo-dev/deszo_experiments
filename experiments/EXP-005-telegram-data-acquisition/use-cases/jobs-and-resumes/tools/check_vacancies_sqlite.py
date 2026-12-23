"""Check the completed vacancy database and time the documented SQL examples."""

from __future__ import annotations

import argparse
import json
import sqlite3
import time
from pathlib import Path


if __package__:
    from . import job_paths
else:
    import job_paths

DEFAULT_DB = job_paths.DATABASE
DEFAULT_QUERIES = job_paths.QUERIES


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, default=DEFAULT_DB)
    parser.add_argument("--queries", type=Path, default=DEFAULT_QUERIES)
    parser.add_argument("--expected-sources", type=int, default=355)
    args = parser.parse_args()
    db = sqlite3.connect(f"file:{args.database.as_posix()}?mode=ro", uri=True)
    try:
        db.execute("PRAGMA query_only=ON")
        complete = db.execute("SELECT value FROM metadata WHERE key='build_complete'").fetchone()
        if not complete or complete[0] != "1":
            raise RuntimeError("Database build is not marked complete")
        counts = {
            table: db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in ("sources", "messages", "vacancies", "vacancy_skills", "contacts")
        }
        counts["original_dates"] = db.execute("SELECT COUNT(*) FROM vacancies WHERE date_source='original_text'").fetchone()[0]
        counts["unknown_dates"] = db.execute("SELECT COUNT(*) FROM vacancies WHERE date_source='unknown'").fetchone()[0]
        counts["source_without_post_url"] = db.execute("SELECT COUNT(*) FROM sources WHERE handle IS NULL").fetchone()[0]
        counts["null_posted_at"] = db.execute("SELECT COUNT(*) FROM messages WHERE posted_at IS NULL").fetchone()[0]
        counts["size_bytes"] = args.database.stat().st_size
        counts["declared_messages"] = db.execute("SELECT SUM(imported_messages) FROM sources").fetchone()[0]
        print(json.dumps(counts, ensure_ascii=False))
        if counts["sources"] != args.expected_sources:
            raise RuntimeError(f"Expected {args.expected_sources} channel sources, found {counts['sources']}")
        if counts["messages"] < counts["vacancies"]:
            raise RuntimeError("More vacancies than messages")
        if counts["declared_messages"] != counts["messages"]:
            raise RuntimeError("Source/message totals disagree")
        if counts["unknown_dates"]:
            raise RuntimeError("Some vacancies have no usable date")

        sql = args.queries.read_text(encoding="utf-8")
        statements: list[str] = []
        buffer: list[str] = []
        for line in sql.splitlines(keepends=True):
            buffer.append(line)
            candidate = "".join(buffer)
            if sqlite3.complete_statement(candidate):
                statements.append(candidate.strip())
                buffer.clear()
        if "".join(buffer).strip():
            raise RuntimeError("Unterminated SQL statement in query examples")
        for index, statement in enumerate(statements, 1):
            start = time.perf_counter()
            rows = db.execute(statement).fetchall()
            elapsed = time.perf_counter() - start
            print(f"query {index}: {len(rows)} rows in {elapsed:.3f}s")
            if index == 1:
                print("query 1 plan:", json.dumps(db.execute("EXPLAIN QUERY PLAN " + statement).fetchall(), ensure_ascii=False))
        fts_hits = db.execute("SELECT COUNT(*) FROM messages_fts WHERE messages_fts MATCH 'python'").fetchone()[0]
        print(f"FTS python hits: {fts_hits}")
        if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise RuntimeError("SQLite quick_check failed")
        print("PRAGMA quick_check: ok")
        if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise RuntimeError("Foreign-key integrity check failed")
        print("PRAGMA foreign_key_check: ok")
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
