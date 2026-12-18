"""Object-level R2 and R3 controls using the untouched WDA-03 implementations."""

from copy import deepcopy
import sys
from local import OLD, check, load, save, name

sys.path.insert(0, str(OLD))
import reader as legacy
import score


def extension():
    key, _ = next(
        (k, e)
        for k, e in load(OLD / "catalog.json").items()
        if e["id"] == "B1-html" and e["engine"] == "lxml"
    )
    r = deepcopy(legacy.fetch(key)[0])
    g = load(OLD / "gold/blind.json")["B1-html"]
    for blocks in (r["blocks"], g["blocks"]):
        note = next(b for b in blocks if b.get("pos") == [1, 4, 1])
        note["pos"][1] = 5
        extra = [deepcopy(b) for b in blocks if b.get("pos", [])[:2] == [1, 3]]
        for i, b in enumerate(extra):
            b.update(
                text=["Станок-9", "1", "15", "20"][i],
                path=b["path"].replace("tbody[1]/tr[1]", "tbody[1]/tr[2]"),
            )
            b["pos"][1] = 4
            if "id" in b:
                b["id"] = f"extra{i}"
        ix = blocks.index(note)
        blocks[ix:ix] = extra
    g["rows"].insert(1, [1, 4])
    g["relations"].extend(
        [[[1, 4, c], h] for (t, y, c), h in g["relations"] if t == 1 and y == 3]
    )
    # Counterfactual on the score objects only. No changed bytes are published.
    return r, g


def reproduce():
    catalog = load(OLD / "catalog.json")
    key = next(
        k for k, e in catalog.items() if e["id"] == "table" and e["engine"] == "lxml"
    )
    rows = legacy.query(key)["rows"]
    cells = [
        b["text"]
        for b in legacy.context(legacy.fetch(key)[0], 1, 2)
        if b["kind"] == "cell"
    ]
    try:
        legacy.query(key + "#row-1-2")
    except ValueError as exc:
        error = str(exc)
    else:
        raise ValueError("unexpected R2 success")
    check(
        rows == [] and error == "not_verified" and cells == ["DMU 50", "3", "2023"],
        "R2",
    )
    r, g = extension()
    failure = [score.acceptance(r, g, 1, i) for i in (3, 4)]
    counts = [
        [
            len(legacy.context(r, 1, i)),
            len([b for b in g["blocks"] if b.get("pos", [0])[0] == 1]),
        ]
        for i in (3, 4)
    ]
    check(
        failure == ["incomplete_context"] * 2 and all(x != y for x, y in counts), "R3"
    )
    return {
        "R2": dict(address=key + "#row-1-2", cells=cells, rows=rows, error=error),
        "R3": dict(
            derived_from=name(r),
            outcomes=failure,
            reopen_sizes=counts,
            rows=[[1, 3], [1, 4]],
        ),
    }


if __name__ == "__main__":
    from local import encode

    if "--counterfactual" in sys.argv:
        sys.stdout.buffer.write(encode(extension()))
    elif "--check" in sys.argv:
        check(reproduce() == load("checks/before.json"), "baseline")
    else:
        save("checks/before.json", reproduce())
