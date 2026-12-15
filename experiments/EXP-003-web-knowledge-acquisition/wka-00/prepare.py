"""Rebuild the evaluator's UTF-8 views from independent, already downloaded files."""
from pathlib import Path
import hashlib
import json

from lxml import html
from pypdf import PdfReader

BASE = Path(__file__).resolve().parent
REF = BASE.parent / ".local" / "ref"
FROZEN = BASE / "sources.json"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build():
    # Keep whitespace in source paragraphs. Page separators belong to this view only.
    h = html.fromstring((REF / "H.html").read_text("utf-8"))
    lists = h.xpath("//ol")
    sections = {f"{i}.{j}": li.text_content() for i, ol in enumerate(lists, 1)
                for j, li in enumerate(ol.xpath("./li"), 1)}
    pages = {str(i): p.extract_text() for i, p in enumerate(PdfReader(REF / "P.pdf").pages, 1)}
    return {"H": sections, "P": pages}


def main():
    frozen = json.loads(FROZEN.read_text("utf-8")) if FROZEN.exists() else None
    result = {}
    for doc, parts in build().items():
        source = REF / ("P.pdf" if doc == "P" else "H.html")
        meta = frozen[doc] if frozen else json.loads((REF / f"{doc}.json").read_text("utf-8"))
        if sha(source.read_bytes()) != meta["sha256"]:
            raise ValueError(f"{doc}: different document version")
        data = b""
        ranges = {}
        for part, txt in parts.items():
            start = len(data)
            data += txt.encode()
            ranges[part] = [start, len(data)]
            data += b"\f"
        if frozen and sha(data) != meta["text_sha256"]:
            raise ValueError(f"{doc}: different extraction")
        anchors = {}
        if frozen:
            for key, anchor in meta["anchors"].items():
                a, b = anchor["bytes"]
                if sha(data[a:b]) != anchor["sha256"] or ranges[anchor["part"]] != anchor["context"]:
                    raise ValueError(f"{key}: anchor changed")
            anchors = meta["anchors"]
        else:
            # This evaluator-only input is not needed for replay of a frozen version.
            for key, (part, target) in json.loads((REF / "targets.json").read_text("utf8"))[doc].items():
                import re
                matches = list(re.finditer(r"\s+".join(map(re.escape, target.split())), parts[part]))
                if len(matches) != 1:
                    raise ValueError(key)
                match = matches[0]
                a = ranges[part][0] + len(parts[part][:match.start()].encode())
                b = a + len(match.group().encode())
                anchors[key] = {"part": part, "context": ranges[part], "bytes": [a, b],
                                "sha256": sha(data[a:b])}
                if doc == "P":
                    anchors[key]["printed"] = str(int(part) - 4)
        (REF / f"{doc}.txt").write_bytes(data)
        result[doc] = dict(meta, text_sha256=sha(data), text_bytes=len(data), anchors=anchors)
    if not frozen:
        result["H"]["version"] = "1.2, 2022-10-01"
        result["P"]["version"] = "NIST SP 800-145, 2011-09, errata 2012-04-27"
        result["N"] = json.loads((REF / "N.json").read_text("utf8"))
        with FROZEN.open("x", encoding="utf8", newline="\n") as out:
            out.write(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    print("H/P: checked source bytes, text, contexts and anchors")


if __name__ == "__main__":
    main()
