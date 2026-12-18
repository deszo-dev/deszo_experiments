"""Optional isolated stacks. Pass only local byte buffers and explicit artifacts."""

import contextlib, sys, io
from functools import lru_cache
from common import ROOT


@lru_cache
def converter():
    from docling.datamodel.accelerator_options import (
        AcceleratorDevice,
        AcceleratorOptions,
    )
    from docling.datamodel.base_models import InputFormat
    from docling.datamodel.pipeline_options import (
        PdfPipelineOptions,
        TableStructureOptions,
        TableFormerMode,
    )
    from docling.document_converter import DocumentConverter, PdfFormatOption

    opts = PdfPipelineOptions(
        artifacts_path=ROOT / ".temp/models",
        do_ocr=False,
        enable_remote_services=False,
        do_table_structure=True,
        table_structure_options=TableStructureOptions(mode=TableFormerMode.FAST),
        accelerator_options=AcceleratorOptions(
            device=AcceleratorDevice.CPU, num_threads=2
        ),
    )
    return DocumentConverter(
        allowed_formats=[InputFormat.PDF],
        format_options={InputFormat.PDF: PdfFormatOption(pipeline_options=opts)},
    )


def docling(data, pages):
    with contextlib.redirect_stdout(sys.stderr):
        from docling.datamodel.base_models import DocumentStream

        result = converter().convert(
            DocumentStream(name="snapshot.pdf", stream=io.BytesIO(data))
        )
        doc = result.document
        raw = doc.export_to_dict()
    blocks = []
    losses = []
    tid = 0
    for item, _ in doc.iterate_items():
        if not getattr(item, "prov", []):
            continue
        pr = item.prov[0]
        pg = pr.page_no
        height = doc.pages[pg].size.height

        def coords(b):
            b = b.to_top_left_origin(page_height=height)
            return [b.l, b.t, b.r, b.b]

        if item.label.value == "table":
            tid += 1
            for c in sorted(
                item.data.table_cells,
                key=lambda x: (x.start_row_offset_idx, x.start_col_offset_idx),
            ):
                if not c.bbox:
                    losses.append("unlocated_cell")
                    continue
                kind = (
                    "header"
                    if c.column_header
                    else "footnote"
                    if c.text.startswith("*") and c.col_span > 1
                    else "cell"
                )
                blocks.append(
                    dict(
                        kind=kind,
                        page=pg,
                        box=coords(c.bbox),
                        text=c.text,
                        pos=[
                            tid,
                            c.start_row_offset_idx + 1,
                            c.start_col_offset_idx + 1,
                        ],
                        span=[c.row_span, c.col_span],
                    )
                )
        elif getattr(item, "text", None):
            url = getattr(item, "hyperlink", None)
            block = dict(
                text=item.text,
                page=pg,
                box=coords(pr.bbox),
                kind={
                    "section_header": "heading",
                    "title": "heading",
                    "list_item": "list",
                }.get(item.label.value, "text"),
            )
            if url:
                block.update(kind="link", href=str(url), target=str(url))
            blocks.append(block)
    if not tid:
        losses.append("no_table_grid")
    if not any(b["kind"] == "link" for b in blocks):
        losses.append("links_unverified")
    return raw, blocks, losses


def crawl(s, url):
    with contextlib.redirect_stdout(sys.stderr):
        from crawl4ai.content_scraping_strategy import LXMLWebScrapingStrategy
        from web_adapter import lxml_dom

        result = LXMLWebScrapingStrategy().scrap(
            url, s, word_count_threshold=0, keep_data_attributes=True
        )
        raw = (
            result.model_dump(mode="json") if hasattr(result, "model_dump") else result
        )
        return raw, lxml_dom(raw["cleaned_html"])["tree"]
