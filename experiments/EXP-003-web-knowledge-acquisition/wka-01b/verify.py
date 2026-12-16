"""Offline checks for the public tree. Python 3.11 with -S is sufficient."""

import csv
import sys
import unittest
from prepare import HERE, get, check, sha
from metrics import FIELDS, OUTCOMES, PAIRS
import test_checks


def checksums():
    root = HERE.parent
    manifest = root / "reports/WKA-01B.sha256"
    files = set()
    for line in manifest.read_text("utf8").splitlines():
        digest, name = line.split("  ", 1)
        path = (root / name).resolve()
        check(root in path.parents and name not in files, "unsafe entry")
        data = path.read_bytes()
        if name == "reports/WKA-01B-plan.md":
            data = data.replace(b"\r\n", b"\n")
        check(sha(data) == digest, "changed " + name)
        files.add(name)
    required = {p.relative_to(root).as_posix() for p in HERE.iterdir() if p.is_file()}
    required.update(
        "reports/WKA-01B" + suffix for suffix in ["-plan.md", ".md", ".csv"]
    )
    check(files == required, "unexpected file list")
    return len(files)


def aggregates():
    m = get(HERE / "manifest.json")
    for field, path in [
        ("protocol_sha256", HERE / "PROTOCOL.md"),
        ("selector_sha256", HERE / "select_text.py"),
        ("v1_checksums_sha256", HERE.parent / "reports/WKA-01A.sha256"),
    ]:
        check(m[field] == sha(path.read_bytes()), "changed " + field)
    check(
        m["status"] == "PILOT ONLY" and m["access"] == "dev" and not m["WKA01_closed"],
        "access",
    )
    with (HERE.parent / "reports/WKA-01B.csv").open(
        encoding="utf8", newline=""
    ) as stream:
        reader = csv.DictReader(stream)
        check(reader.fieldnames == FIELDS, "CSV fields")
        rows = list(reader)
    table = {}
    for row in rows:
        key = tuple(row[k] for k in FIELDS[:5])
        check(
            key not in table
            and key[0] in m["comparisons"]
            and key[1] in ["dev", "closed"],
            "CSV key",
        )
        n, den = int(row["numerator"]), int(row["denominator"])
        check(n >= 0 and den >= 0 and int(row["families"]) >= 0, "invalid counts")
        if row["lo95"]:
            check(
                0 <= float(row["lo95"]) <= float(row["hi95"]) <= 1
                and 0 < float(row["permutation_p"]) <= 1
                and n <= den,
                "diagnostic",
            )
        table[key] = (n, den)

    def count(metric, split=None, method=None):
        return sum(
            v[0]
            for (s, t, k, z, a), v in table.items()
            if metric == z
            and (split is None or t == split)
            and (method is None or a == method)
        )

    for t in ("dev", "closed"):
        part = m[t]
        for label in OUTCOMES:
            check(count("class_count", t, label) == part[label], "class")
        check(count("class_count", t) == part["tasks"] == count("retained", t), "split")
        check(count("evidence_links", t) == part["links"], "links")
        for series in "FIKL":
            cells = m["comparisons"][series]
            total, n = table[series, t, "all", "retained", "all"]
            check(
                sum(
                    table[series, t, "all", "confusion", i + "/" + j][0]
                    for i in OUTCOMES
                    for j in OUTCOMES
                )
                == n,
                "blind matrix",
            )
            for pair in PAIRS:
                usable, base = table[series, t, "all", "pair_tasks", pair]
                check(
                    base == total
                    and usable <= base
                    and (cells[pair] == "BLOCKED") == (usable == 0),
                    "pair scope",
                )
            check(
                table[series, t, "all", "dry_calls", "A"][0]
                == total
                == table[series, t, "all", "dry_calls", "B"][0],
                "singles",
            )
    for field in ("links", "documents", "families", "tasks"):
        check(m["dev"][field] + m["closed"][field] == m[field], "total " + field)
    check(m["initial"] == count("confusion") == m["tasks"] + m["excluded"], "losses")
    check(m["requests"] == count("dry_calls") == 2 * (m["tasks"] + m["sets"]), "calls")
    check(m["request_bytes"] == count("payload_bytes"), "bytes")
    return len(rows)


if __name__ == "__main__":
    n = checksums()
    rows = aggregates()
    print("Public package", n, "files,", rows, "aggregate rows")
    result = unittest.TextTestRunner().run(
        unittest.defaultTestLoader.loadTestsFromModule(test_checks)
    )
    sys.exit(not result.wasSuccessful())
