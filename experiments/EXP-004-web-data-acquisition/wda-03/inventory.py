"""Capture pinning information during preparation only."""

import importlib.metadata as md
import platform
import sys

from common import Path, save, seal


def inventory():
    packages = {}
    for d in md.distributions():
        data = d.metadata
        license = (
            data.get("License-Expression")
            or data.get("License")
            or ", ".join(
                c for c in data.get_all("Classifier", []) if c.startswith("License")
            )
        )
        packages[d.name] = dict(version=d.version, license=license[:160] or None)
    return packages


if __name__ == "__main__":
    prefix = Path(sys.prefix)
    packages = inventory()
    files = {}

    def add(f, key):
        files[key] = seal(f.read_bytes())

    for d in (Path(".temp/models"), Path(".temp/tessdata")):
        for f in d.rglob("*"):
            if f.is_file():
                add(f, f.as_posix())
    for f in [".temp/font.ttf", ".temp/target/release/wda-native.exe"]:
        add(Path(f), f)
    lib = prefix / "Lib/site-packages"
    for suffix in ("*.dll", "*.pyd"):
        for f in lib.rglob(suffix):
            add(f, f.relative_to(lib).as_posix())
    save(
        "environment.json",
        dict(
            files=files,
            packages=packages,
            python=platform.python_version(),
            os=platform.platform(),
        ),
    )
    Path("requirements.lock").write_bytes(
        "".join(f"{k}=={v['version']}\n" for k, v in sorted(packages.items())).encode()
    )
