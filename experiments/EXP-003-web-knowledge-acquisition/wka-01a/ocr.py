"""Optional local discovery for scanned statements. Never admits a record."""

import asyncio
import re
import sys
from contextlib import closing

from financial import pdf, raw
from winrt.windows.globalization import Language
from winrt.windows.graphics.imaging import BitmapPixelFormat, SoftwareBitmap
from winrt.windows.media.ocr import OcrEngine
from winrt.windows.storage.streams import DataWriter


async def read(data, n, scale=3):
    engine = OcrEngine.try_create_from_language(Language("ru-RU"))
    with pdf.PdfDocument(data) as doc, closing(doc[n - 1]) as page:
        bmp = page.render(scale=scale, grayscale=True)
        writer = DataWriter()
        writer.write_bytes(bytes(bmp.buffer))
        img = SoftwareBitmap.create_copy_from_buffer(
            writer.detach_buffer(), BitmapPixelFormat.GRAY8, bmp.width, bmp.height
        )
        scan = await engine.recognize_async(img)
        return [
            (round(line.words[0].bounding_rect.y / scale), line.text)
            for line in scan.lines
        ]


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        path, page_number = arg.split(":")
        lines = asyncio.run(
            read(raw("data/raw/" + path.replace("_", "/") + ".pdf"), int(page_number))
        )
        print(
            arg,
            [
                (i, text)
                for i, text in lines
                if i < 130 or re.search(r"итого|всего", text, re.I)
            ][:20],
        )
