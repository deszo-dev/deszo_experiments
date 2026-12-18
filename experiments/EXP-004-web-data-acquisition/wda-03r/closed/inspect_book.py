"""Independent post-typesetting checks. Uses Poppler, pypdf and lxml, no WDA reader."""

import argparse
import io
import json
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

from lxml import html
from PIL import Image
from pypdf import PdfReader

from plates import require, save, sha


def load(path):
    return json.loads(path.read_bytes())


def inspect(root, report):
    report.mkdir(parents=True, exist_ok=True)
    manifest = load(root / "manifest.json")
    answers = load(root / "gold.json")
    require(set(answers) == set(manifest), "scope")
    versions = set()
    layouts = defaultdict(dict)
    samples = []
    proof = {}
    counts = Counter()
    for key, m in manifest.items():
        p = root / m["ref"]
        a = answers[key]
        h = sha(p.read_bytes())
        require(h == m["sha256"] == a["version"] and h not in versions, "hash")
        require(p.stat().st_size == m["bytes"], "bytes")
        versions.add(h)
        layouts[m["layout"]][m["kind"]] = p
        if m["kind"] == "html":
            dom = html.document_fromstring(
                p.read_bytes(),
                parser=html.HTMLParser(encoding="utf-8", no_network=True),
            )
            for hidden in dom.xpath("//*[@hidden]"):
                hidden.drop_tree()
            for b in a.get("blocks", []) + [
                c for obs in a.get("observations", []) for c in obs["context"]
            ]:
                nodes = dom.xpath(b["path"])
                require(
                    len(nodes) == 1 and nodes[0].text_content() == b["text"],
                    "HTML reference",
                )
                counts["html_locators"] += 1
        else:
            pdf = PdfReader(p)
            for b in a.get("blocks", []) + [
                c for obs in a.get("observations", []) for c in obs["context"]
            ]:
                page = pdf.pages[b["page"] - 1]
                x, y, r, z = b["box"]
                require(
                    0 <= x < r <= page.mediabox.width
                    and 0 <= y < z <= page.mediabox.height,
                    "PDF region",
                )
                counts["pdf_locators"] += 1
        counts[m["kind"]] += 1
    for lid, files in sorted(layouts.items()):
        readers = {k: PdfReader(p) for k, p in files.items() if k != "html"}
        proof[lid] = []
        for pg, digital in enumerate(readers["digital"].pages, 1):
            raw = subprocess.check_output(
                [
                    "pdftoppm",
                    "-r",
                    "216",
                    "-gray",
                    "-png",
                    "-singlefile",
                    "-f",
                    str(pg),
                    "-l",
                    str(pg),
                    str(files["digital"]),
                ]
            )
            raster = Image.open(io.BytesIO(raw)).convert("L")
            expected = raster.tobytes()
            require(bool(digital.extract_text()), "no_layer")
            for kind, reader in readers.items():
                require(len(reader.pages) == len(readers["digital"].pages), "pages")
                page = reader.pages[pg - 1]
                if kind == "scan" or (kind == "mixed" and pg > 1):
                    require(
                        not page.extract_text() and len(page.images) == 1,
                        "hidden_layer",
                    )
                    im = page.images[0].image
                    require(
                        im.size == raster.size
                        and im.convert("L").tobytes() == expected,
                        "scan_pixels",
                    )
                    counts["matching_rasters"] += 1
                elif kind == "mixed":
                    require(
                        page.get_contents().get_data()
                        == digital.get_contents().get_data(),
                        "mixed_text",
                    )
                    counts["matching_text_pages"] += 1
            proof[lid].append(sha(expected))
            raster.thumbnail((725, 400))
            samples.append(raster)
    for batch in range(0, len(samples), 6):
        small = samples[batch : batch + 6]
        step = max(s.height for s in small) + 8
        sheet = Image.new("L", (1470, step * ((len(small) + 1) // 2) + 8), 195)
        for i, s in enumerate(small):
            sheet.paste(s, (6 + (i % 2) * 732, (i // 2) * step + 4))
        sheet.save(report / f"contact-{batch // 6}.png")
    result = dict(
        manifest=sha((root / "manifest.json").read_bytes()),
        gold=sha((root / "gold.json").read_bytes()),
        counts=counts,
        raster_sha256=proof,
    )
    save(report / "inspection.json", result)
    print(result["manifest"], result["gold"], counts)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("report", type=Path)
    a = parser.parse_args()
    inspect(a.root, a.report)
