"""Проверка опубликованных материалов WDA-00 без установки пакетов и без сети."""
import csv
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
REPORTS = ROOT / "reports"
# Compute over LF text so that Git checkouts with CRLF work as well.
CHECKSUMS = {
    HERE / "PROTOCOL.md": "031cd3e579b70c40f1cdf77e30c1ff05975993fa280f848592319f45f852e0b1",
    HERE / "sources.csv": "861d88c9568f1248ea836105330d0602bac392b6994658a77db4bdf3e8fb303c",
    REPORTS / "WDA-00.csv": "682757ce1dc4e2d2b1b1cd3b12303acb2977127fac5cde9286c513f6b0b1834d",
}
EXPECTED = {"Web Search": 9, "Web Fetch": 10, "Crawler": 5,
            "Parser": 5, "Scraper": 8, "Indexer": 3}


def require(condition, error):
    if not condition:
        raise ValueError(error)


def read_csv(path, key, width):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        keys = reader.fieldnames or []
        require(len(keys) == len(set(keys)) == width, f"{path}: columns")
        rows = {}
        for n, row in enumerate(reader, 2):
            require(None not in row and all(v and v.strip() for v in row.values()),
                    f"{path}:{n}: missing or extra cells")
            require(row[key] not in rows, f"{path}:{n}: duplicate {row[key]}")
            rows[row[key]] = row
    return rows


def check_matrix():
    sources = read_csv(HERE / "sources.csv", "source_id", 9)
    matrix = read_csv(REPORTS / "WDA-00.csv", "id", 28)
    require(len(sources) == 133 and len(matrix) == 40, "inventory changed")
    require(len({row["product"] for row in matrix.values()}) == 17, "product count")
    for key, source in sources.items():
        uri = urlsplit(source["url"])
        require(uri.scheme == "https" and uri.hostname and not uri.username,
                f"{key}: expected public reference URL")
        require(source["accessed"] == "2026-12-16", f"{key}: source date")
        require(source["evidence"] in {"doc", "code", "vendor", "observed"},
                f"{key}: evidence")
    require(sources.keys().isdisjoint(matrix), "ambiguous row and source IDs")
    seen, used = set(), set()
    for key, row in matrix.items():
        item = tuple(row[field] for field in
                     ("product", "edition", "deployment", "version_reference", "function"))
        require(item not in seen, f"{key}: duplicate comparison")
        seen.add(item)
        require(row["as_of"] == "2026-12-16", f"{key}: matrix date")
        ids = row["sources"].split()
        require(set(ids) <= sources.keys() and len(ids) == len(set(ids)),
                f"{key}: unknown or repeated source")
        require({sources[i]["evidence"] for i in ids} == set(row["evidence"].split("+")),
                f"{key}: evidence types")
        used.update(ids)
    require(used == sources.keys(), f"Unused sources: {sources.keys()-used}")
    counts = Counter(row["function"] for row in matrix.values())
    require(counts == EXPECTED, f"Unexpected coverage: {counts}")
    for function in counts:
        candidates = {r["product"] for r in matrix.values() if r["function"] == function
                      and r["decision"].startswith(("основной", "резерв", "кандидат"))}
        require(len(candidates) >= 2, f"{function}: too few alternatives")
    print(f"{len(matrix)} rows, {len(sources)} source entries, {dict(counts)}")


def check_links():
    files = [ROOT.parents[1] / "README.md", ROOT / "README.md", HERE / "PROTOCOL.md",
             REPORTS / "WDA-00.md", REPORTS / "WDA-01-plan.md"]
    count = 0
    for file in files:
        body = file.read_text(encoding="utf-8")
        if file == files[0]:
            body = next(s for s in body.splitlines() if s.startswith("| EXP-004 "))
        for link in re.findall(r"\]\(([^)]+)\)", body):
            uri = urlsplit(link)
            if uri.scheme or not uri.path:
                continue
            require((file.parent / uri.path).is_file(), f"{file.name}: {link}")
            count += 1
    print(f"{count} local links OK")


def check_example():
    text = (ROOT / "DOCUMENT_HANDOFF.md").read_text(encoding="utf-8")
    example = json.loads(text.split("```json", 1)[1].split("```", 1)[0])
    rep = example["representation"]
    content = rep["text"].encode("utf-8")
    require(len(content) == rep["byte_length"] and
            sha256(content).hexdigest() == rep["sha256"], "example integrity")
    blocks = {b["id"]: b for b in example["blocks"]}
    for field in example["fields"]:
        block = blocks[field["block_id"]]
        start, end = field["range"]
        require(block["range"][0] <= start < end <= block["range"][1],
                "field outside block")
        require(content[start:end].decode("utf-8") == field["raw"], "field mismatch")
        a, b = blocks[block["header_id"]]["range"]
        require(field["unit"] in content[a:b].decode("utf-8"), "unit missing")
    print("Handoff example OK")


if __name__ == "__main__":
    for path, expected in CHECKSUMS.items():
        content = path.read_text(encoding="utf-8").encode("utf-8")
        require(sha256(content).hexdigest() == expected, f"{path.name}: SHA-256 mismatch")
    check_matrix()
    check_links()
    check_example()
