"""Private C specifications. Release only after sealing both passes."""

import argparse
from pathlib import Path

from plates import Sheet, build

KINDS = ("html", "digital", "scan", "mixed")


def collection():
    groups = {}
    for n in (1, 2):
        district = ("Север", "Юг")[n - 1]
        q = str(2 + n)
        suffix = "А" if n == 2 else ""
        pages = [
            Sheet(
                "Отчёт участка / " + district,
                [
                    "Модель",
                    ("Выпуск, шт.", "2022"),
                    ("Выпуск, шт.", "2023"),
                    ("Выпуск, шт.", "2024"),
                ],
                [
                    ["Линия-70" + suffix, "11", "11", "12"],
                    ["Линия-7О" + suffix, "", "0", q],
                    ["Линия-70К" + suffix, "2", "5", "7"],
                    ["Атлас-4" + suffix, "8", "1", "4"],
                ],
            ),
            Sheet(
                "Поставки / " + district,
                ["2024, шт.", "2023, шт.", "Модель", "Склад"],
                [
                    [q + " [1]", "8", "Зонд-18", "Корпус 1"],
                    ["2", "8 [2]", "Зонд-18К", "Корпус 2"],
                    ["3", "0", "Зонд-19", "Корпус 1"],
                ],
                ["[1] Включён образец", "[2] Учтён возврат"],
                notes={(1, 1): 1, (2, 2): 2},
                tag="article",
                pitch=40,
            ),
            Sheet(
                "Маршрут сборки / " + district,
                ["Цех", "Модель", ("Передача, шт.", "2024"), ("Передача, шт.", "2021")],
                [
                    ["Первый", "Риф-3", "7", q],
                    [None, "Риф-4", "0", "7"],
                    ["Третий", "Риф-3Б", "7", "1"],
                ],
                spans={(1, 1): 2},
                tag="div",
                pitch=34,
            ),
            Sheet(
                "Контрольный остаток / " + district,
                ["Узел", "2021, шт.", "Модель", "2023, шт.", "2024, шт."],
                [
                    ["Привод", "0", "Фаза-6", "20", "8"],
                    ["Вал", q, "Фаза-6К", "3", ""],
                    ["Опора", "2", "Лист-11", "2", "2"],
                    ["Основа", "6", "Лист-12", "4", "3"],
                ],
                pitch=37,
                tag="article",
            ),
            Sheet(
                "Ведомость инструмента / " + district,
                [("Выдача, шт.", "2023"), ("Выдача, шт.", "2024"), "Модель"],
                [["7", "7", "МК-15"], ["6", "3", "МК-15М"], ["12", q, "МК-150"]],
                pitch=32,
                tag="section",
            ),
            Sheet(
                "Учёт резерва / " + district,
                ["Модель", "Группа", "2024, шт."],
                [
                    ["Грань-11", "Первая\nсмена", "6"],
                    ["Грань-11Б", "Запас", q + " *"],
                    ["Грань-12", "Ремонт", "0"],
                ],
                ["* Включая резерв линии"],
                notes={(2, 3): 1},
                pitch=45,
                tag="div",
            ),
            Sheet(
                "Сводная ведомость / " + district,
                [
                    "Модель",
                    ("Запас, шт.", "2024"),
                    ("Запас, шт.", "2023"),
                    ("Выдано, шт.", "2024"),
                    ("Выдано, шт.", "2023"),
                ],
                [
                    ["Маяк-9", "1", "4", "0", q],
                    ["Маяк-9М", "6", "7", "7", "2"],
                    ["Маяк-11", "6", "", "11", "4"],
                ],
                pitch=39,
                tag="article",
            ),
            Sheet(
                "План ремонта / " + district,
                ["Зона", "Модель", "2024, шт.", "Смена"],
                [
                    ["Дальняя", "Ось-18", "1", "Утро"],
                    ["Ближняя", "Ось-18", q, "Вечер"],
                    ["Опытная", "Ось-22", "0", "День"],
                    ["Основная", "Ось-23", "6", "Ночь"],
                ],
                spans={(1, 2): 2},
                pitch=38,
                tag="section",
            ),
        ]
        # The two rows above share one physical model cell.
        pages[-1].body[1][1] = None
        for i, s in enumerate(pages, 1):
            s.margin = 20 + 2 * i
            s.link = f"manual/sheet-{n}.html#info"
            groups.setdefault(f"C{i:02d}", ([], KINDS))[0].append(s)
    return groups


def label(sheets, layouts, kind, m):
    blocks, relations, links, rows = [], [], [], []
    for t, (s, l) in enumerate(zip(sheets, layouts, strict=True), 1):
        for b in l["web" if kind == "html" else "paper"]:
            if b["kind"] == "link" and (kind == "scan" or (kind == "mixed" and t > 1)):
                b = dict(kind="text", text=b["text"], page=t, box=b["box"])
            blocks.append(b)
        relations.extend(l["relations"])
        links.extend(l["notes"])
        rows.extend([[t, s.depth + r] for r in range(1, len(s.body) + 1)])
    return dict(
        blocks=blocks,
        relations=relations,
        notes=links,
        rows=rows,
        abstain=dict(quote="Справка", reason="ambiguous"),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path)
    parser.add_argument("font", type=Path)
    a = parser.parse_args()
    build(a.out, a.font, collection(), "03R", label)
