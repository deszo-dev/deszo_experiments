"""Build the text-only study corpus from the four independent HTTP captures."""
import logging
import re
import sys
from lxml import html
from pypdf import PdfReader
from lab import D, LOCAL, CASES, read, dump, require, sha
from locator import normal

ORIG = LOCAL / "b"
logging.getLogger("pypdf").setLevel(logging.ERROR)


def flat(s):
    return " ".join(s.split())


def text(el):
    return flat(el.text_content())


def row(s):
    # Set footnote numbers directly after the label. Keep all 13 cells.
    return re.sub(r"(?<=[a-z)])\s+(?=\d+(?:,\d+)?$)", "", flat(s))


class Builder:
    def __init__(self, doc):
        self.doc = doc
        self.data = b""
        self.blocks = []
        self.anchors = {}
        self.context = set()
        self.p = None

    def put(self, name, section, kind, s):
        if isinstance(s, list):
            s = " | ".join(s)
        require(s.strip() and name not in {b["id"] for b in self.blocks}, name)
        start = len(self.data)
        self.data += s.strip().encode()
        self.blocks.append(dict(id=name, section=section, kind=kind, page=self.p,
                                bytes=[start, len(self.data)], sha256=sha(s.strip().encode())))
        self.data += b"\n\n"

    def anchor(self, name, block, needle, window, point, **meta):
        b = next(x for x in self.blocks if x["id"] == block)
        x, y = b["bytes"]
        txt = self.data[x:y].decode()
        hits = list(re.finditer(r"\s+".join(map(re.escape, needle.split())), txt))
        require(len(hits) == 1, (name, block, txt[:120]))
        m = hits[0]
        a = x + len(txt[:m.start()].encode())
        z = a + len(m[0].encode())
        require(len(m[0].split()) <= 12, "anchor length")
        self.anchors[name] = dict(block=block, page=b["page"], point=point, section=b["section"],
                                 bytes=[a, z], context=[x, y], sha256=sha(self.data[a:z]),
                                 window=window, **meta)
        self.context.update(window)

    def short(self, path):
        if self.doc == "HS":
            root = html.fromstring(path.read_bytes().decode())
            for n, elem in enumerate(root.xpath('//p[@class="article__time"]|//h3[@class="title"]|//p[@class="releaseTime"]')):
                self.put(f"h{n}", "header", "heading", text(elem))
            first = root.xpath('//p[contains(.,"Recent indicators")]')[0]
            for i, elem in enumerate(first.getparent().xpath("./p")[:5], 1):
                self.put("p"+str(i), "body", "paragraph", text(elem))
        else:
            pdf = PdfReader(path)
            self.p = 1
            a, b = [p.extract_text().splitlines() for p in pdf.pages[:2]]
            self.put("h0", "header", "heading", flat(a[2]))
            for i, (l, u) in enumerate([(5, 9), (9, 14), (14, 21), (21, 24)], 1):
                self.put("p"+str(i), "body", "paragraph", "\n".join(s.strip() for s in a[l:u]))
            self.p = 2
            self.put("p4b", "body", "paragraph", "\n".join(s.strip() for s in b[2:5]))
            self.put("p5", "body", "paragraph", "\n".join(s.strip() for s in b[5:10]))
        split = ["p4b"] if self.doc == "PS" else []
        self.anchor("A", "p1", "expand at a solid pace", ["p1", "p2"], 1)
        self.anchor("B", "p3", "by 1/2 percentage point to 4-3/4 to 5 percent", ["p2", "p3", "p4"]+split, 3)
        self.anchor("C", "p5", "by 1/4 percentage point", ["p4"]+split+["p5"], 5)

    def long_html(self, path):
        root = html.fromstring(path.read_bytes().decode())
        tables = root.xpath('//div[@class="data-table"]')
        self.put("h0", "header", "heading", text(root.xpath('//div[@class="dates"]')[0]))
        self.put("h1", "header", "heading", text(root.xpath('//h4')[0]))
        self.put("intro", "summary", "paragraph", text(tables[0].getprevious().getprevious()))
        for key, table in zip(("outstanding", "levels", "flows"), tables, strict=True):
            self.put(key+"-title", key, "heading", row(text(table.xpath("./h5")[0])))
            self.put(key+"-unit", key, "unit", text(table.xpath("./span")[0]))
            i = 0
            for tr in table.xpath(".//tr"):
                if not text(tr):
                    continue
                cells = [text(cell) for cell in tr if text(cell)]
                if len(cells) == 1 and cells[0].startswith("Terms of Credit"):
                    key = "terms"
                    self.put("terms-title", key, "heading", "Terms of Credit")
                    self.put("terms-unit", key, "unit", cells[0][len("Terms of Credit"):].strip())
                    i = 0
                    continue
                if key != "terms" and i < 2:
                    kind = "columns"
                else:
                    cells[0] = row(cells[0])
                    kind = "row" if len(cells) > 1 else "heading"
                self.put(f"{key}-{i}", key, kind, cells)
                i += 1
        notes = root.xpath('//div[@class="footnotes"]')[0]
        self.put("schedule", "notes", "paragraph", text(notes.xpath("./p")[0]))
        self.put("notes-title", "notes", "heading", text(notes.xpath("./h3")[0]))
        for n, item in enumerate(notes.xpath("./ol/li"), 1):
            self.put(f"n{n}", "notes", "footnote", f"{n}. {text(item)}")
        self.put("key", "notes", "legend", text(notes.xpath("./p")[-1]))

    def long_pdf(self, path):
        pdf = PdfReader(path)
        for self.p, page in enumerate(pdf.pages, 1):
            lines = [s.strip() for s in page.extract_text().splitlines()]
            key = ("outstanding","levels","flows")[self.p-1]
            if self.p == 1:
                self.put("h0","header","heading",flat(lines[0]))
                self.put("h1","header","heading",flat(lines[1]))
                self.put("intro","summary","paragraph","\n".join(lines[2:4]))
                base, last = 4, 17
            else:
                base, last = 0, 31
            self.put(key+"-title", key, "heading", lines[base])
            h = 6 if self.p == 1 else 3
            self.put(key+"-unit", key, "unit", " ".join(lines[base+1:h]))
            self.put(key+"-0", key, "columns", lines[h].split())
            hdr = re.sub(r"(?<=\w)\s+([rp])\b", r"\1", lines[h+1]).split()
            self.put(key+"-1", key, "columns", hdr)
            for i, s in enumerate(lines[h+2:last], 2):
                self.pdf_row(key, i, s)
            if self.p == 1:
                self.put("terms-title", "terms", "heading", lines[17])
                self.put("terms-unit", "terms", "unit", lines[18])
                for i, s in enumerate(lines[19:32]):
                    self.pdf_row("terms", i, s)
                self.put("schedule", "notes", "paragraph", lines[32])
                self.put("pointer", "notes", "paragraph", lines[33])
            else:
                if self.p == 2:
                    self.put("notes-title","notes","heading",lines[31])
                begin, end = ((32,45) if self.p == 2 else (31,42))
                notes = re.split(r"(?m)(?=^\d+\. )", "\n".join(lines[begin:end]))
                for note in filter(None, notes):
                    n = int(note.split(".")[0])
                    self.put(f"n{n}", "notes", "footnote", re.sub(r"^(\d+\.) +", r"\1 ", note))
                if self.p == 3:
                    self.put("key","notes","legend",lines[42])

    def pdf_row(self,key,i,s):
        cells = s.rsplit(None, 13)
        if len(cells) == 14:
            cells[0] = row(cells[0])
            self.put(f"{key}-{i}", key, "row", cells)
        else:
            self.put(f"{key}-{i}", key, "heading", row(s))

    def long_anchors(self):
        self.anchor("A", "intro", "consumer credit increased 2.4 percent", ["intro"], 1)
        target = next(b for b in self.blocks if "567.0" in self.data[slice(*b["bytes"])].decode()
                      and b["section"] == "levels")
        k = int(target["id"].split("-")[1])
        group = max(n for n in range(k) if
                    next(b["kind"] for b in self.blocks if b["id"]==f"levels-{n}") == "heading")
        self.anchor("B", target["id"], "567.0",
                    ["levels-title","levels-unit","levels-0","levels-1",f"levels-{group}",
                     "levels-18",target["id"]],
                    None, unit="billions of dollars", row="Nonrevolving / Credit unions", column="Nov 2024")
        self.anchor("C", "n10", "boats, motorcycles and recreational vehicles are not included", ["n9","n10"], 10)

    def build(self):
        path = ORIG / (self.doc + (".html" if self.doc[0]=="H" else ".pdf"))
        src = read(ORIG / (self.doc+".json"))
        require(sha(path.read_bytes()) == src["sha256"], "source hash")
        if self.doc[1] == "S":
            self.short(path)
        else:
            (self.long_html if self.doc[0]=="H" else self.long_pdf)(path)
            self.long_anchors()
        require(self.context.issubset({b["id"] for b in self.blocks}), self.context)
        self.data = self.data.removesuffix(b"\n\n") + b"\n"
        for b in self.blocks:
            lo, hi = b["bytes"]
            b["third"] = (lo+hi)*3//(2*len(self.data))+1
        spans = [round(a["bytes"][0]/len(self.data),3) for a in self.anchors.values()]
        print(self.doc, len(self.data), len(re.findall(r"[^|\s]+", self.data.decode())), len(self.blocks), spans)
        info = dict(**src, text_sha256=sha(self.data),text_bytes=len(self.data),
                    words=len(re.findall(r"[^|\s]+", self.data.decode())),blocks=self.blocks,
                    anchors=self.anchors,window=[b["id"] for b in self.blocks if b["id"] in self.context])
        return info


if __name__ == "__main__":
    CASES.mkdir(exist_ok=True)
    manifest = {}
    for doc in ("HS","PS","HL","PL"):
        builder = Builder(doc)
        manifest[doc] = builder.build()
        (CASES/(doc+".txt")).write_bytes(builder.data)
    dump(D/"manifest.json",manifest)
