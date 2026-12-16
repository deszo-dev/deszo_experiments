"""Before registration only. No clients or server imported."""

from common import *
import gzip, subprocess, io
from reportlab.pdfgen import canvas

hashes = {
    "urls.jsonl": "67e329ffbf3b6d7f1aff8fdfb4930e0a563f59b41613266729581fb725521724",
    "late-links.jsonl": "2dffcf4569e3207ee07fbe313c5aacdc854b003626a3230ab5e81a395c85a734",
}


def inputs():
    union = {}
    for tag, name in zip(("a", "b"), hashes):
        src = subprocess.check_output(
            [
                "git",
                "show",
                "93ca1a0:experiments/EXP-004-web-data-acquisition/wda-00a/" + name,
            ]
        )
        assert sha(src) == hashes[name]
        for i, s in enumerate(src.splitlines(), 1):
            rec = json.loads(s)
            url = rec["url"]
            d = union.setdefault(
                url,
                dict(
                    url=url,
                    source_id=rec["source_id"],
                    sources={},
                    expected="pdf" if url.lower().endswith(".pdf") else "html",
                ),
            )
            assert d["source_id"] == rec["source_id"]
            d["sources"][tag] = {"line": i, "origins": rec["origins"]}
            if tag == "a":
                d["previous"] = rec["version"]
    assert len(union) == 14
    return [
        dict(v, case_id=f"P{i:02}", order=("ABR" if i % 2 else "RBA"))
        for i, v in enumerate(sorted(union.values(), key=lambda d: d["url"]), 1)
    ]


def fixtures():
    FIX.mkdir(exist_ok=True)
    html = (
        '<!doctype html>\r\n<html><head><meta charset="utf-8"></head><body>  Оборудование   цеха\r\n'
        "<table><tr><th>Модель</th><th>Количество, шт.</th><th>Год</th></tr>\r\n"
        "<tr><td>DMU 50</td><td>3</td><td>2023</td></tr></table></body></html>\r\n"
    )
    b = io.BytesIO()
    c = canvas.Canvas(b, pagesize=(480, 360), invariant=1, pageCompression=0)
    c.setTitle("WDA-01 synthetic table")
    c.drawString(28, 320, "Model | Quantity, pcs | Year")
    c.drawString(28, 298, "DMU 50 | 3 | 2023")
    c.drawString(28, 254, "Reference")
    c.linkURL("https://example.invalid/wda-01", (28, 249, 140, 270))
    c.showPage()
    c.drawString(28, 320, "Notes: synthetic fixture, page two.")
    c.showPage()
    c.save()
    root = b'<!doctype html><html><head><meta charset="utf-8"></head><body><table><tbody id="rows"></tbody></table><a id="file" href="/download" download="sample.pdf">File</a><script src="/row.js"></script></body></html>'
    data = {
        "table.dat": html.encode(),
        "update.dat": html.replace(">3<", ">4<").encode(),
        "legacy.dat": html.replace("utf-8", "windows-1251").encode("cp1251"),
        "sample.pdf": b.getvalue(),
        "table.gz": gzip.compress(html.encode(), mtime=0),
        "large.gz": gzip.compress(b"A" * (CAP + 1), mtime=0),
        "large.dat": b"X" * (CAP + 1),
        "stub.dat": b"<html><body>Service unavailable</body></html>",
        "root.dat": root,
        "row.dat": b'window.addEventListener("load",()=>{document.getElementById("rows").innerHTML="<tr id=ready><td>DMU 50</td><td>3</td></tr>";});',
    }
    for k, v in data.items():
        (FIX / k).write_bytes(v)
    return data


def cases():
    tests = []

    def add(name, out="ok", file=None, kind="html", route=None, steps=None, **kwargs):
        path = "/" + (route or name)
        tests.append(
            dict(
                case_id=name,
                path=path,
                expect=out,
                expected=kind,
                fixture=file,
                steps=steps if steps is not None else [path],
                **kwargs,
            )
        )

    add("table", file="table.dat", route="version")
    add("alias", file="table.dat")
    add("cached", "reused", "table.dat", route="version", conditional=True)
    add("orphan", "no_base", conditional=True)
    add("changed", file="update.dat", route="version", conditional=True)
    add("legacy", file="legacy.dat")
    add("pdf", file="sample.pdf", kind="pdf")
    add("gzip", file="table.dat", gzip=True)
    add("chunked", file="table.dat")
    add("redirect", file="table.dat", steps=["/redirect", "/middle", "/alias"])
    add("cycle", "cycle", steps=["/cycle", "/back"])
    add("outside", "boundary")
    add("deep", "redirect_limit", steps=["/deep", "/d2", "/d3"])
    for n in (403, 404, 429, 503):
        add("s" + str(n), "http_" + str(n))
    add("fake", "type", kind="pdf")
    add("stub", "placeholder")
    add("broken", "incomplete")
    add("timeout", "timeout", ms=400)
    add("oversize", "limit")
    add("expand", "decoded_limit", gzip=True)
    add("cancel", "cancel")
    add("missing", "unavailable", steps=[])
    return tests


if __name__ == "__main__":
    data = fixtures()
    write("cases.jsonl", cases())
    write("inputs.jsonl", inputs())
    save(
        "oracle.json",
        dict(
            inputs=hashes,
            fixtures={k: signature(v) for k, v in data.items()},
            anchors={
                "html": ["Модель | Количество, шт. | Год", "DMU 50 | 3 | 2023"],
                "pdf": ["Model | Quantity, pcs | Year", "DMU 50 | 3 | 2023"],
            },
        ),
    )
