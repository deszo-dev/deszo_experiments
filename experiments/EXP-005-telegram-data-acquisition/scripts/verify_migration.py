"""Recheck the TGA-00 material from EXP-005. Never open a session."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from tga_paths import data_directory


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_file(root: Path, name: str, row: dict) -> Path:
    file = root / name
    if not file.resolve().is_relative_to(root):
        raise ValueError("Path outside verification root")
    if file.stat().st_size != row["bytes"] or digest(file) != row["sha256"]:
        raise ValueError("Byte count or digest differs")
    return file


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, help="Optional separate comparison to the import source")
    parser.add_argument("--archives", action="store_true", help="Also validate CRCs and members")
    args = parser.parse_args()
    root = data_directory()
    source = args.source.resolve(strict=True) if args.source else None
    manifest = root / "migration.jsonl"
    summary = json.loads((root / "migration-summary.json").read_text("utf-8"))
    if digest(manifest) != summary["manifest_sha256"]:
        raise SystemExit("Manifest digest differs from the transfer receipt")
    counts, sizes = Counter(), Counter()
    seen = set()
    with manifest.open(encoding="utf-8") as stream:
        for line, raw in enumerate(stream, 1):
            row = json.loads(raw)
            try:
                if row["path"] in seen or row["group"] == "sessions":
                    raise ValueError("Invalid entry")
                file = check_file(root, row["path"], row)
                if source:
                    original = check_file(source, row["source"], row)
                    if file.samefile(original):
                        raise ValueError("Storage is shared with source")
                if args.archives and file.suffix.lower() == ".zip":
                    with ZipFile(file) as archive:
                        if archive.testzip() is not None:
                            raise ValueError("ZIP CRC error")
            except (ValueError, OSError) as exc:
                raise SystemExit(f"Verification failed at private manifest line {line} ({type(exc).__name__})") from None
            seen.add(row["path"])
            counts[row["group"]] += 1
            sizes[row["group"]] += row["bytes"]
    for key, measured in (("counts", counts), ("bytes", sizes)):
        expected = dict(summary[key])
        expected.pop("sessions", None)
        if measured != expected:
            raise SystemExit(f"Invalid aggregate: {key}")
    print(json.dumps({"verified": len(seen), "bytes": sum(sizes.values()),
                      "compared_source": bool(source), "archive_crc": args.archives,
                      "sessions": "excluded", "counts": counts}))


if __name__ == "__main__":
    main()
