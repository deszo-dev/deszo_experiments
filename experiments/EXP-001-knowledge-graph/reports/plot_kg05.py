"""Render KG-05 batch/targeted medians and sample ranges from an audited manifest."""

import json
import math
import sys
from pathlib import Path


def plot(manifest):
    m = json.loads(manifest.read_bytes())
    if m["status"] != "PASS" or m["profile"] != "screen":
        raise ValueError("expected a completed screen")
    columns = sorted(m["widths"])
    items = [
        w[k] / 1000
        for arm in ("B2-B", "B2-T", "B3-B", "B3-T")
        for w in m["arms"][arm]["widths"].values()
        for k in ("min_us", "max_us")
    ]
    lo = math.floor(math.log10(min(items)))
    hi = math.ceil(math.log10(max(items)))
    blue, orange, ink = "#205F9C", "#B6451B", "#132D43"
    out = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="1240" height="552" viewBox="0 0 1240 552" role="img" aria-labelledby="t d">',
        '<title id="t">KG-05. Время проверки компаний с доказательствами</title>',
        '<desc id="d">Две диаграммы с логарифмической шкалой времени. Показаны медианы и диапазоны трёх измерений при пакетном и целевом чтении.</desc>',
        '<rect width="1240" height="552" rx="12" fill="#F5F8FA"/>',
        '<g font-family="Segoe UI, Arial, sans-serif">',
    ]

    def text(x, y, s, size=15, color=ink, weight=400, anchor="start"):
        out.append(
            f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}" font-weight="{weight}" text-anchor="{anchor}">{s}</text>'
        )

    def line(x, y, u, v, c, w=1):
        out.append(
            f'<line x1="{x:.1f}" y1="{y:.1f}" x2="{u:.1f}" y2="{v:.1f}" stroke="{c}" stroke-width="{w}"/>'
        )

    def ypos(value):
        return 416 - 270 * (math.log10(value) - lo) / (hi - lo)

    text(35, 43, "Время запроса с доказательствами", 26, ink, 650)
    text(
        35,
        71,
        "10 000 фактов   /   400 компаний   /   один запрос за раз",
        16,
        "#4B6478",
    )
    for x, s, c in ((793, "Пакетный", blue), (995, "Целевой", orange)):
        line(x, 42, x + 34, 42, c, 4)
        text(x + 46, 48, s, 18, c, 600)
    for offset, engine, title in (
        (0, "B2", "PostgreSQL + Apache AGE"),
        (603, "B3", "Neo4j Community"),
    ):
        left = offset + 110
        out.append(
            f'<rect x="{offset + 29}" y="92" width="578" height="394" rx="12" fill="white"/>'
        )
        text(offset + 50, 122, title, 19, ink, 650)
        text(offset + 580, 122, "мс  ·  лог. шкала", 14, "#435C72", 400, "end")
        for tick in range(lo, hi + 1):
            y = ypos(10**tick)
            line(left - 5, y, left + 458, y, "#D3DEE6")
            text(
                left - 14,
                round(y) + 5,
                f"{10**tick:,}".replace(",", " "),
                14,
                "#435C72",
                400,
                "end",
            )

        def xpos(i):
            return left + 8 + i * 435 / max(1, len(columns) - 1)

        for i, n in enumerate(columns):
            text(round(xpos(i)), 442, n, 15, ink, 500, "middle")
        text(
            offset + 329, 471, "Число компаний в запросе", 15, "#435C72", 400, "middle"
        )
        for suffix, c, dx in (("-B", blue, -3), ("-T", orange, 3)):
            data = m["arms"][engine + suffix]["widths"]
            prev = None
            for i, n in enumerate(columns):
                r = data[str(n)]
                x = xpos(i) + dx
                low, mid, high = [
                    ypos(r[k] / 1000) for k in ("min_us", "median_us", "max_us")
                ]
                if prev:
                    line(*prev, x, mid, c, 2.6)
                prev = (x, mid)
                line(x, low, x, high, c, 1.8)
                for y in (low, high):
                    line(x - 5, y, x + 5, y, c, 1.8)
                out.append(
                    f'<circle cx="{x:.1f}" cy="{mid:.1f}" r="4.5" fill="{c}" stroke="white" stroke-width="1"><title>{n} · {r["median_us"] / 1000:.2f} мс</title></circle>'
                )
    text(
        35,
        524,
        "Точка показывает медиану, вертикальный отрезок — минимум и максимум трёх замеров. Размеры выборок по оси X даны равным шагом.",
        16,
        "#435C72",
    )
    out.append("</g></svg>")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    Path(sys.argv[2]).write_text(plot(Path(sys.argv[1])), encoding="utf8", newline="\n")
