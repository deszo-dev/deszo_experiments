"""Pin inputs, software and selectors before measurements."""

import platform
import sys
from local import Path, check, digest, load, resolve, save

BASE02 = "01b50ee1db2ecbc77eda4d61d99b59ebddf512cc"
BASE03 = "c3a5398294e34278580f9355d9152abf2c717500"
BASEPLAN = "e8969e56a46e27e03ba31a153ca189271da5946a"
LOCK = "fe1608d9990e816e5b70b3e8aeed48b966188a08030d2c51fbf5ba7b3d929252"
GOLD = "b2ca31dc9f5b932b208d39afae369065866a7cfe8cd51d2ca6afbc31bceeb75d"
SUM = "da5582e6e9136283e14bfcbff683f2c957af1303e1707788d12a95c25ccddaac"


def registration(base):
    check(digest(base / "SHA256SUMS") == SUM, "WDA-02")
    check(digest("closed/manifest.json") == LOCK, "closed_manifest")
    check(len(load("closed/manifest.json")) == 32, "closed_size")
    for group in ("closed", "open"):
        for d in load(group + "/manifest.json").values():
            f = resolve(group, d["ref"])
            check(digest(f) == d["sha256"] and f.stat().st_size == d["bytes"], "file")

    def pins(refs):
        return {p: digest(p) for p in refs}

    return dict(
        baselines=dict(WDA02=BASE02, WDA03=BASE03, plan=BASEPLAN),
        closed_gold=GOLD,
        generators={
            "plates.py": "64f22726dc38f3fcb705c856eb10cdef38c4cff5cc8433ec89dfefb0dd9e4a8e",
            "book03.py": "899831c1cbeb5fa3cd60e46b7b90c52b81205417e1affed418deae31520a2daa",
        },
        windows=platform.platform(),
        python=platform.python_version(),
        crawler={
            p: digest(base / p)
            for p in ["SHA256SUMS", "results/wda-03.jsonl", "results/measure.jsonl"]
        },
        inputs=pins(
            [
                "../wda-03/" + p
                for p in [
                    "manifest.json",
                    "SHA256SUMS",
                    "sealed.json",
                    "requirements.lock",
                    "native/Cargo.lock",
                    "environment.json",
                    "run.py",
                    "common.py",
                    "pdf_adapter.py",
                    "web_adapter.py",
                    "handoff.py",
                ]
            ]
            + [
                "open/manifest.json",
                "closed/manifest.json",
                "profiles.json",
                "candidate.schema.json",
            ]
        ),
        modules=pins(
            "reader.py local.py source.py run.py worker.py project.py".split()
        ),
        binaries=pins(
            [
                ".temp/target/release/wda-native.exe",
                ".temp/font.ttf",
                ".temp/tessdata/eng.traineddata",
                ".temp/tessdata/rus.traineddata",
            ]
        ),
    )


if __name__ == "__main__":
    target = Path(sys.argv[2])
    check(not target.exists(), "registration_exists")
    save(target, registration(Path(sys.argv[1])))
