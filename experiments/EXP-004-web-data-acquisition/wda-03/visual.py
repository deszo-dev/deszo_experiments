"""Compare the derivatives against an independent Poppler rendering at native scan resolution."""

import subprocess
from PIL import Image, ImageChops, ImageStat
from common import Path, check, save


def render(path):
    prefix = Path(".temp") / "comparison"
    subprocess.run(
        ["pdftoppm", "-gray", "-png", "-r", "216", str(path), str(prefix)], check=True
    )
    return [Image.open(f"{prefix}-{i}.png").convert("L") for i in (1, 2)]


def main():
    check(Path("gold/blind.json").exists(), "wait for reveal")
    stats = {}
    preview = None
    for index, lid in enumerate(
        [f"D{i + 1}" for i in range(4)] + [f"B{i + 1}" for i in range(8)]
    ):
        if not index % 4:
            preview = Image.new("RGB", (1100, 1224), "#a9bbc7")
        root = Path("corpus") / lid
        ref = render(root / "digital.pdf")
        for pos, im in enumerate(ref):
            page = im.copy()
            page.thumbnail((535, 295))
            preview.paste(page, (pos * 550 + 4, index % 4 * 306 + 4))
        if index % 4 == 3:
            preview.save(f".temp/checked{index // 4}.png")
        for name in ("mixed", "scan"):
            for pg, (a, b) in enumerate(
                zip(ref, render(root / (name + ".pdf")), strict=True), 1
            ):
                check(a.size == b.size, "size")
                diff = ImageChops.difference(a, b)
                mean = ImageStat.Stat(diff).mean[0]
                stats[f"{lid}-{name}-{pg}"] = dict(
                    size=a.size, mae=round(mean, 5), max=diff.getextrema()[1]
                )
    save("checks/render.json", stats)
    print(
        len(stats), "page comparisons, max MAE", max(d["mae"] for d in stats.values())
    )


if __name__ == "__main__":
    main()
