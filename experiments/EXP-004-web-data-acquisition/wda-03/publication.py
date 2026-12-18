"""Post-measurement repair for the open two-page integration sample only.
Never replace a sealed prediction or apply this projection to a scored layout.
"""

from common import check, sha, encode
from handoff import publish


def split_sample(doc, obj):
    r = obj["record"]
    check(doc["split"] == "integration" and doc["id"] == "sample", "integration_only")
    raw = obj["raw"]
    check(
        not raw["tables"] and len(raw["texts"]) == len(r["blocks"]),
        "unmatched_provenance",
    )
    out = []
    for b, v in zip(r["blocks"], raw["texts"], strict=True):
        check(b["text"] == v["text"] and b["kind"] == "text", "text_identity")
        last = 0
        for region in v["prov"]:
            start, end = region["charspan"]
            box = region["bbox"]
            pg = region["page_no"]
            check(
                last <= start < end <= len(v["text"])
                and not v["text"][last:start].strip(),
                "charspan",
            )
            page = r["pages"][pg - 1]
            check(
                box["coord_origin"] == "BOTTOMLEFT" and not page["rotation"], "origin"
            )
            h = page["crop"][3]
            out.append(
                dict(
                    page=pg,
                    kind="text",
                    text=v["text"][start:end],
                    box=[box["l"], h - box["t"], box["r"], h - box["b"]],
                )
            )
            last = end
        check(last == len(v["text"]), "charspan_end")
    rep = r["representation"]
    settings = dict(
        rep["settings"],
        parent=rep["id"],
        projection="docling-charspan/1",
        raw=sha(encode(raw)),
    )
    return publish(
        doc,
        rep["producer"],
        settings,
        out,
        rep["losses"] + ["page_split_after_measurement", "no_table_grid"],
        r["pages"],
    )
