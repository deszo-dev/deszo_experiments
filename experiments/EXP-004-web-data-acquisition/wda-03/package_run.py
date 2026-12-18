"""Separate the pre-run checks, sealing the output and revealing the references."""

from common import Path, load, check, save, sha, seal
import shutil, sys
from run import series


def before():
    lock = load("environment.json")
    for k, v in lock["files"].items():
        p = Path(k) if k.startswith(".temp/") else Path(".venv/Lib/site-packages") / k
        check(seal(p.read_bytes()) == v, k)
    check(not Path("gold/blind.json").exists(), "answers already public")
    plan = load("series.json")
    for kind, engines in plan.items():
        for engine in engines:
            check(engine in series[kind], "engine")
            f = Path(".temp/dev") / f"0-{kind}-{engine}.json.gz"
            rows = load(f)
            check(
                len(rows) >= 5 and not rows[0][0]["error"], "incomplete dev " + engine
            )
            d = Path("results") / f.name
            d.parent.mkdir(exist_ok=True)
            if d.exists():
                check(d.read_bytes() == f.read_bytes(), "immutable")
            else:
                shutil.copyfile(f, d)
    print("dev receipts stored")


def seal_results():
    plan = load("series.json")
    files = {}
    for n in (0, 1, 2):
        for kind, engines in plan.items():
            for engine in engines:
                f = Path("results") / f"{n}-{kind}-{engine}.json.gz"
                check(f.exists(), str(f))
                files[f.as_posix()] = sha(f.read_bytes())
    check(not Path("sealed.json").exists(), "sealed")
    save("sealed.json", files)
    print(len(files), "bundles sealed")


def reveal():
    for f, h in load("sealed.json").items():
        check(sha(Path(f).read_bytes()) == h, "sealed")
    check(not Path("gold/blind.json").exists(), "opened")
    for k, name in [("blind", "blind.json"), ("seed", "seed.bin")]:
        src = Path(".temp") / ("seed" if k == "seed" else name)
        check(sha(src.read_bytes()) == load("freeze.json")[k], "hash " + k)
        shutil.copyfile(src, Path("gold") / name)


if __name__ == "__main__":
    {"before": before, "seal": seal_results, "reveal": reveal}[sys.argv[1]]()
