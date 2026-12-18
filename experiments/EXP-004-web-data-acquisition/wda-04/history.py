"""Rebuild a regression-only manifest from the four pinned historical handoffs.

IDs 'table' and 'update' are the two versions at one WDA-01 URL, 'sample'
is its PDF. B8-scan and B8-mixed are preserved. For the manual use the
representative of 177feb9ee88b864f2f453cf906ddfe36a2b00bbc5958b396de492f2c2371adaf.
Aliases are retained outside the worker inputs. Reuse here is by version and
format, for field regression only. Base-dependent links are tested in 03R B.
"""

import argparse
from collections import Counter
from pathlib import Path

from common import ROOT, load, offline, require, save, sha

SOURCES = {
    "../wda-03": "e6b8b3f5eca00e6e5611aa0223dc760230aaed2369c1cd41c24f29bc30cd0556",
    "open": "0eedb4aa237de143f6b85ec8db3dbc38e4c6ed839836408b0655b3d1924b12d8",
    "closed": "fe1608d9990e816e5b70b3e8aeed48b966188a08030d2c51fbf5ba7b3d929252",
    "bridge": "c47b89d8d05d13c5532ef84b5ca788bf74d1cd92b6b0f7a00a2a291307d9ae30",
}


def prepare(reader, destination):
    require(not destination.exists(), "fresh_directory_required")
    manifest, seen, aliases = {}, {}, {}
    items = destination / "objects"
    items.mkdir(parents=True)
    for group, expected in SOURCES.items():
        folder = (reader / group).resolve()
        path = folder / "manifest.json"
        require(sha(path.read_bytes()) == expected, "registration")
        for key, entry in load(path).items():
            src = entry.get("source", {})
            rights = entry.get("rights", src.get("rights"))
            require(
                rights == src.get("rights", rights) == "synthetic_test_only", "access"
            )
            p = (folder / entry["ref"]).resolve()
            require(
                p.is_relative_to(folder)
                or (
                    group == "../wda-03" and p.is_relative_to(reader.parent / "wda-01")
                ),
                "outside_source",
            )
            data = p.read_bytes()
            version = sha(data)
            require(
                version == entry["sha256"] and len(data) == entry["bytes"],
                "changed_version",
            )
            kind = "digital" if entry["kind"] == "pdf" else entry["kind"]
            rep = seen.setdefault((version, kind), key)
            aliases.setdefault(rep, []).append(
                dict(group=group, key=key, url=src.get("url"), final=src.get("final"))
            )
            if rep != key:
                continue
            require(rep not in manifest, "id_collision")
            source = {
                k: src[k]
                for k in (
                    "origin",
                    "url",
                    "final",
                    "parent",
                    "retrieved_at",
                    "published_at",
                )
                if k in src
            }
            source["rights"] = rights
            manifest[rep] = dict(
                id=rep,
                kind=kind,
                document_id=entry.get("document_id", rep),
                ref="objects/" + version,
                bytes=len(data),
                sha256=version,
                rights=rights,
                source=source,
            )
            (items / version).write_bytes(data)
    require(
        {"table", "update", "sample", "B8-scan", "B8-mixed"} <= set(manifest),
        "coverage",
    )
    save(destination / "manifest.json", manifest)
    save(destination.with_suffix(".origins.json"), aliases)
    print(len(manifest), Counter(e["kind"] for e in manifest.values()))
    print(
        "manual",
        seen[
            "177feb9ee88b864f2f453cf906ddfe36a2b00bbc5958b396de492f2c2371adaf",
            "digital",
        ],
    )
    print("manifest", sha((destination / "manifest.json").read_bytes()))


if __name__ == "__main__":
    offline()
    parser = argparse.ArgumentParser()
    parser.add_argument("reader", type=Path, help="path to wda-03r")
    parser.add_argument("--out", type=Path, default=ROOT / ".temp/history")
    args = parser.parse_args()
    prepare(args.reader.resolve(), args.out.resolve())
