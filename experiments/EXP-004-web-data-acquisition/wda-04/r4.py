"""R4: count positions in the historical, already disclosed, filtered handoff."""

import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

from common import ROOT, lines, load, offline, require, save, sha

COMMIT = "c3a5398294e34278580f9355d9152abf2c717500"
HASH = "50977c8233f9065aab71128ab87dc77ae3b4d9e2664002042bffc1e4e1e01a8a"


def history(old):
    src = Path(old) / "wda-04.jsonl"
    require(sha(src.read_bytes()) == HASH, "WDA-03 export hash")
    data = lines(src)
    positions = defaultdict(list)
    levels = Counter()
    for row in data:
        _doc, version, _rep, table, index = re.fullmatch(
            r"([^/]+)/([0-9a-f]{64})/([0-9a-f]{64})#row-(\d+)-(\d+)", row["address"]
        ).groups()
        require(
            any(
                b["kind"] == "cell" and b["pos"][:2] == [int(table), int(index)]
                for b in row["blocks"]
            ),
            "absent row",
        )
        require(row["split"] in ("dev", "blind"), "split")
        positions[version, int(table), int(index)].append(row)
        levels[row["level"]] += 1
    splits = Counter()
    for group in positions.values():
        require(len({r["split"] for r in group}) == 1, "split leakage")
        require(len({r["engine"] for r in group}) == len(group), "duplicate engine")
        splits[group[0]["split"]] += 1
    require(
        (len(data), len(positions), splits) == (197, 94, dict(dev=32, blind=62)), "R4"
    )
    return dict(
        commit=COMMIT,
        sha256=HASH,
        rows=len(data),
        positions=len(positions),
        split=dict(splits),
        engines=dict(Counter(r["engine"] for r in data)),
        multiplicity=dict(Counter(str(len(g)) for g in positions.values())),
        levels=dict(levels),
        allowed="debug_only",
        recall=None,
    )


if __name__ == "__main__":
    offline()
    result = history(sys.argv[1])
    receipt = ROOT / "checks/r4.json"
    if "--write" in sys.argv:
        save(receipt, result)
    require(result == load(receipt), "R4 receipt")
    print(result)
