"""Read the frozen population again via the approved runner. No replacement sampling."""

import sys
import time
from common import PRIVATE, read, save, digest, require, now
from archive import Session, Split, audit, search


def reread(path):
    audit(path)
    base = read(path / "candidate.json")
    run = Session()
    require(not run.run("pins"), "pin probe")
    rows = []
    for s in base["parts"]:
        lo, hi = s["lo"], s["hi"]
        size = 1000
        while True:
            try:
                out = run.run("find", lo, hi, size + 1)
            except Split:
                require(size > 100, "too many retries")
                size //= 2
                time.sleep(3)
                continue
            page = search.candidates(out, size)
            rows.extend(page["companies"])
            if not page["has_more"]:
                break
            lo = rows[-1]["company_id"]
    require(not run.run("pins") and rows == base["rows"], "changed population")
    save(
        run.path / "repeat.json",
        dict(
            run=run.id,
            first=base["research_id"],
            started=run.started,
            ended=now(),
            output_sha256=digest(rows),
            count=len(rows),
            receipts=run.receipts,
            errors=run.errors,
        ),
    )
    print(run.id, len(rows), len(run.receipts), len(run.errors), "identical")


if __name__ == "__main__":
    reread(PRIVATE / sys.argv[1])
