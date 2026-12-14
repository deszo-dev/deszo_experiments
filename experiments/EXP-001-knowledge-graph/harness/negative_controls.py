"""Recompute the answer digest after tampering. Structural checks alone must not pass."""

import csv
from copy import deepcopy

from fixtures.generate import ROOT
from harness.check import assessment, digest, require


def check_tampering(doc, data, bindings):
    with (ROOT / "kg-00/oracle.tsv").open(encoding="utf8") as source:
        rows = [
            r
            for r in csv.DictReader(source, delimiter="\t")
            if r["status"] != "INVARIANT"
        ]
    index = {
        name: {r["id"]: r for r in table} for name, table in data["tables"].items()
    }

    def reject(arm, case, path, replacement):
        i = next(i for i, g in enumerate(bindings) if g["case"] == case)
        a = deepcopy(doc["answers"][arm][i])
        parent = a
        for k in path[:-1]:
            parent = parent[k]
        require(parent[path[-1]] != replacement, "ineffective tamper control")
        parent[path[-1]] = replacement
        del a["id"]
        a["id"] = digest(a)
        try:
            assessment(a, rows[i], bindings[i], data["queries"][i], index, arm)
        except (ValueError, KeyError, IndexError):
            return
        raise ValueError(f"Accepted altered {case} {path}")

    attacks = [
        ("E57", ["proof"], []),
        ("E57", ["rules"], []),
        ("E58", ["edges"], [{"id": "r4", "version": 1}]),
        ("E63", ["proof", 0, "polarity"], "negative"),
        ("E64", ["proof", 0, "source_version"], "0" * 64),
        ("T01", ["proof", 0, "assertion"], "0" * 64),
        ("T36", ["proof", 0, "source"], "src:hidden16"),
        (
            "T37",
            ["proof"],
            doc["answers"]["B4" if "B4" in doc["answers"] else "B1"][0]["proof"],
        ),
        ("T38", ["edges"], [{"id": "hidden", "version": 1}]),
        ("T14", ["parts", 1, "action"], "HOLD"),
        ("E45", ["parts", 1, "reason"], "REUSE_ATTEMPT"),
        ("T11", ["parts", 0, "attempt"], None),
        ("T45", ["gap", "deficit"], 0),
        ("E13", ["gap", "missing"], []),
        ("T46", ["certificate", "checked"], []),
        ("T53", ["fallback"], False),
        ("T49", ["need_search"], False),
    ]
    for arm in doc["answers"]:
        for case, path, replacement in attacks:
            reject(arm, case, path, replacement)
    return len(doc["answers"]) * len(attacks)
