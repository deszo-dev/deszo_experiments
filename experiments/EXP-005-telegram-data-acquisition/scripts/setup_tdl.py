"""Check a local Windows tdl binary. Download the pinned archive only on demand."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import sys
from urllib.request import urlopen
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from tga_paths import data_directory

VERSION = "0.20.3"
ARCHIVE = "tdl_Windows_64bit.zip"
ZIP_HASH = "a908fe0e8aef387e50f3861ddcbd4f47b9c915153845ab05017a66478c0c530b"
EXE_HASH = "e451a5d78b1dc94c436aba7245efbc7ac95deef1aacc9a014d3dc055a87c6169"
URL = f"https://github.com/iyear/tdl/releases/download/v{VERSION}/{ARCHIVE}"


def verify(path: Path, expected: str) -> None:
    with path.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != expected:
            raise SystemExit(f"SHA-256 mismatch for {path.name}. No replacement performed.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="Never download the archive")
    args = parser.parse_args()
    base = data_directory() / "runtime" / "tdl"
    exe = base / "bin" / "tdl.exe"
    package = base / ARCHIVE
    if not exe.exists():
        if not package.exists():
            if args.offline:
                raise SystemExit(f"Missing {ARCHIVE} in {base}")
            with urlopen(URL, timeout=90) as response:
                payload = response.read()
            if hashlib.sha256(payload).hexdigest() != ZIP_HASH:
                raise SystemExit("Unexpected tdl release archive, refusing to install.")
            base.mkdir(parents=True, exist_ok=True)
            with package.open("xb") as target:
                target.write(payload)
        verify(package, ZIP_HASH)
        exe.parent.mkdir(parents=True, exist_ok=True)
        with ZipFile(package) as bundle:
            for name in ("LICENSE", "README.md", "README_zh.md", "tdl.exe"):
                path = exe.parent / name
                if not path.exists():
                    with path.open("xb") as target:
                        target.write(bundle.read(name))
    verify(exe, EXE_HASH)
    print(f"EXP-005 / tdl {VERSION} SHA-256 OK")


if __name__ == "__main__":
    main()
