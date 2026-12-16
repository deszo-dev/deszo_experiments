"""Public replay for a checkout with none of the private data or dependencies."""

import csv
import sys
import unittest

from bundle import check
from records import DIR, get, sha
import test_audit


def audit():
    root = DIR.parent
    digest_list = root / "reports/WKA-01A.sha256"
    verified = set()
    for entry in digest_list.read_text("utf8").splitlines():
        expected, rel = entry.split("  ", 1)
        target = (root / rel).resolve()
        check(root in target.parents and rel not in verified, "invalid checksum list")
        data = target.read_bytes()
        if rel == "reports/WKA-01A-plan.md":
            data = data.replace(b"\r\n", b"\n")
        check(sha(data) == expected, "changed " + rel)
        verified.add(rel)
    required = {"reports/WKA-01A.md", "reports/WKA-01A.csv", "reports/WKA-01A-plan.md"}
    required.update(
        p.relative_to(root).as_posix() for p in DIR.iterdir() if p.is_file()
    )
    check(required == verified, "incomplete manifest")
    meta = get(DIR / "manifest.json")
    check(sha((DIR / "PROTOCOL.md").read_bytes()) == meta["protocol_sha256"], "method")
    with (root / "reports/WKA-01A.csv").open(encoding="utf8", newline="") as f:
        rows = list(csv.DictReader(f))
    for part in ("dev", "closed"):
        selected = [r for r in rows if r["split"] == part]
        for kind in ("tasks", "evidence_links"):
            check(
                sum(int(r[kind]) for r in selected)
                == meta[part]["links" if kind == "evidence_links" else "tasks"],
                "count mismatch",
            )
        for fmt in ("PDF", "HTML"):
            direct = [
                r for r in selected if r["format"] == fmt and r["reason"] == "direct"
            ]
            check(
                len(direct) == 1
                and int(direct[0]["documents"]) == meta[part][fmt.lower()],
                "documents",
            )
            check(
                int(direct[0]["tasks"]) == meta[part]["direct_" + fmt.lower()], "direct"
            )
    for kind in ("tasks", "links"):
        check(meta["dev"][kind] + meta["closed"][kind] == meta[kind], "summary")
    check(
        sum(int(r["tasks"]) for r in rows if r["category"].startswith("source_"))
        == meta["upstream_qa_excluded"],
        "QA attrition",
    )
    check(
        sum(int(r["documents"]) for r in rows if r["category"] == "document")
        == meta["upstream_pdf_excluded"],
        "PDF attrition",
    )
    print(
        "Public files",
        len(verified),
        "reported tasks",
        meta["tasks"],
        "evidence links",
        meta["links"],
    )
    result = unittest.TextTestRunner().run(
        unittest.defaultTestLoader.loadTestsFromTestCase(test_audit.Audit)
    )
    check(result.wasSuccessful(), "regression")


if __name__ == "__main__":
    sys.addaudithook(test_audit.deny)
    audit()
