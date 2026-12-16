"""Separate process. Reopen by recorded document and version, reject network operations."""

import sys


def guard(event, args):
    if event in {
        "socket.connect",
        "socket.getaddrinfo",
        "socket.bind",
        "socket.sendto",
        "socket.__new__",
    }:
        raise PermissionError("offline")


sys.addaudithook(guard)
from common import *
from vault import check, kind
import io, time, logging

logging.disable(logging.CRITICAL)


def process(root, entries, exports):
    import pypdf
    from lxml import html, etree

    oracle = read("oracle.json")
    output = []
    for e in entries:
        v = e["version"]
        t = time.perf_counter()
        row = {"operation_id": e["operation_id"], "version_id": v["version_id"]}
        try:
            assert (
                len(v["version_id"]) == 64
                and v["version_id"] == v["original"]["sha256"]
            )
            b = (root / v["version_id"]).read_bytes()
            check(b, v["original"])
            actual = kind(b)
            assert actual == v["kind"]
            if actual == "pdf":
                pdf = pypdf.PdfReader(io.BytesIO(b), strict=False)
                row["pages"] = len(pdf.pages)
                assert row["pages"] > 0
                row["structural"] = "pages"
            else:
                tree = html.document_fromstring(
                    b, parser=html.HTMLParser(no_network=True)
                )
                body = tree.xpath("//body")
                visible = " ".join(
                    tree.xpath(
                        "//body//text()[not(ancestor::script or ancestor::style or ancestor::noscript)]"
                    )
                ).strip()
                row["structural"] = "body_text" if body and visible else "shell"
            row["reopened"] = True
            row["open_ms"] = round((time.perf_counter() - t) * 1000, 3)
            if e.get("export"):
                t = time.perf_counter()
                if actual == "pdf":
                    assert (
                        len(pdf.pages) == 2
                        and pdf.pages[0]["/Annots"][0].get_object()["/A"]["/URI"]
                        == "https://example.invalid/wda-01"
                    )
                    lines = pdf.pages[0].extract_text().splitlines()[:2]
                    loc = {
                        "page": 1,
                        "region": [28, 298, 300, 334],
                        "unit": "pt",
                        "origin": "bottom_left",
                    }
                else:
                    lines = [
                        " | ".join(c.text_content() for c in tr.xpath("./th|./td"))
                        for tr in tree.xpath("//table/tr")
                    ]
                    loc = {"xpath": "/html/body/table"}
                assert lines == oracle["anchors"][actual]
                text = "\n".join(lines) + "\n"
                enc = text.encode()
                n = len(lines[0].encode())
                blocks = [
                    dict(id="h", kind="header", range=[0, n], row=1, next="r"),
                    dict(
                        id="r",
                        kind="row",
                        range=[n + 1, len(enc) - 1],
                        row=2,
                        header="h",
                        previous="h",
                    ),
                ]
                assert [
                    enc[s:e].decode() for s, e in (r["range"] for r in blocks)
                ] == lines
                obj = dict(
                    schema="document-handoff/0.1.0",
                    document_id=v["document_id"],
                    version_id=v["version_id"],
                    source=dict(
                        origin="synthetic",
                        rights="test-only",
                        url=e["url"],
                        retrieved_at=e["at"],
                        published_at=None,
                        reason="generated",
                    ),
                    operation_id=e["operation_id"],
                    original=dict(
                        v["original"], ref="fixtures/" + e["fixture"], kind=actual
                    ),
                    representation=dict(
                        id="table-1",
                        format="text/plain",
                        encoding="utf-8",
                        text=text,
                        producer="pypdf/" + pypdf.__version__
                        if actual == "pdf"
                        else "lxml/" + ".".join(map(str, etree.LXML_VERSION)),
                        transform="first table, header and first row, cells joined by ' | ', LF",
                        sha256=sha(enc),
                        byte_length=len(enc),
                        status="partial",
                        loss="outside table, styles, links",
                    ),
                    blocks=blocks,
                    location=loc,
                    field=dict(
                        block="r",
                        column=2,
                        raw="3",
                        unit="pcs",
                        header="h",
                        range=[enc.index(b"3 |"), enc.index(b"3 |") + 1],
                    ),
                )
                save(exports / (actual + ".json"), obj)
                row["export_ms"] = round((time.perf_counter() - t) * 1000, 3)
        except Exception as exc:
            row.update(reopened=False, reason=type(exc).__name__)
        output.append(row)
    return output


if __name__ == "__main__":
    q = json.load(sys.stdin)
    write(q["out"], process(Path(q["vault"]), rows(q["input"]), Path(q["exports"])))
