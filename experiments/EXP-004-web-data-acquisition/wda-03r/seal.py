"""Commit the complete observations before requesting closed reference data."""

from local import Path, check, digest, load, save, lines


def snapshot(names):
    files = {}
    for name in names:
        base = Path("results") / name
        check(base.is_dir(), "missing set " + name)
        for p in sorted(base.rglob("*")):
            if p.is_file():
                files[p.as_posix()] = digest(p)
    return files


def validate():
    frozen = load("freeze.json")
    for group in ("inputs", "modules"):
        for path, expected in frozen[group].items():
            check(digest(path) == expected, "registered " + path)
    for group in ("open", "closed"):
        for item in load(Path(group) / "manifest.json").values():
            check(digest(Path(group) / item["ref"]) == item["sha256"], "input")
    for path in ("sealed.json", "integration.json"):
        mapping = load(path)
        check(
            mapping
            == snapshot(
                ["open0", "C1", "C2"] if path == "sealed.json" else ["B1", "B2"]
            ),
            path,
        )


if __name__ == "__main__":
    for path, groups in (
        ("sealed.json", ["open0", "C1", "C2"]),
        ("integration.json", ["B1", "B2"]),
    ):
        if not all((Path("results") / g).is_dir() for g in groups):
            continue
        if path == "sealed.json":
            check(
                not Path("closed/gold.json").exists() or Path(path).exists(),
                "premature_reveal",
            )
            a, b = [lines(Path("results") / g / "attempts.jsonl") for g in groups[1:]]
            check(len(a) == len(b) == 40, "coverage")
            check(
                [(x["id"], x["engine"]) for x in a]
                == [(x["id"], x["engine"]) for x in b[::-1]],
                "order",
            )
        if not Path(path).exists():
            save(path, snapshot(groups))
        else:
            check(load(path) == snapshot(groups), "changed set")
