"""Deterministic Markdown tables for the public report."""

from common import CLASSES, read
from summary import RECEIPT, recalculate

NAMES = {"F": "F", "I": "I", "FI": "F + I", "S": "I одиночные", "I_all": "I все"}
SPLITS = {"plan": "план", "complete": "полные пары"}


def num(v, digits=0):
    return "—" if v is None else f"{v:,.{digits}f}".replace(",", " ").replace(".", ",")


def pct(v):
    return "—" if v is None else num(v * 100, 1) + "%"


def ci(v):
    return (
        "—"
        if v["delta"] is None
        else num(v["delta"] * 100, 1)
        + " ["
        + " … ".join(num(i * 100, 1) for i in v["interval"])
        + "]"
    )


def table(header, rows):
    def line(cols):
        return "| " + " | ".join(map(str, cols)) + " |"

    return "\n".join(
        [
            line(header),
            line(["---"] + ["---:" for _ in header[1:]]),
            *[line(row) for row in rows],
        ]
    )


def sections(panel):
    coverage = []
    quality = []
    decisions = []
    pricing = []
    savings = []
    changes = []
    details = []
    for s in ("F", "I", "FI", "S", "I_all"):
        for scope in ("plan", "complete") if s in ("F", "I", "FI") else ("plan",):
            data = panel[s + "_" + scope]
            label = NAMES[s] + (" · " + SPLITS[scope] if s in ("F", "I", "FI") else "")
            for mode in ("A", "C"):
                if mode not in data:
                    continue
                d = data[mode]
                t = d["totals"]
                c = d["classes"]
                tag = label + " · " + mode
                if scope == "plan":
                    coverage.append(
                        [
                            tag,
                            d["families"],
                            t["planned_calls"],
                            t["attempts"],
                            t["calls"],
                            d["n"],
                            t["sent"],
                            t["completed"],
                            t["valid"],
                            t["correct"],
                        ]
                    )
                    if s != "FI":
                        for cls in c["classes"]:
                            m = d["assessment"]["confusion"][cls]
                            v = c["by_class"][cls]
                            decisions.append(
                                [
                                    NAMES[s] + " · " + mode + " · " + cls,
                                    *(m.get(k, 0) for k in (*CLASSES, "technical")),
                                    pct(v["precision"]),
                                    pct(v["recall"]),
                                    pct(v["f1"]),
                                    pct(c["macro"]),
                                ]
                            )
                        errors = d["assessment"]["errors"]
                        details.append(
                            [
                                NAMES[s] + " · " + mode,
                                *(
                                    errors.get(k, 0)
                                    for k in (
                                        "subject",
                                        "role",
                                        "relation",
                                        "value",
                                        "unit",
                                        "scale",
                                        "time",
                                        "modality",
                                        "quote",
                                        "coordinates",
                                        "context",
                                        "decision",
                                        "technical",
                                    )
                                ),
                            ]
                        )
                quality.append(
                    [
                        tag,
                        *[
                            v
                            for kind in ("semantic", "proved")
                            for v in [
                                *(d["facts"][kind][k] for k in ("tp", "fp", "fn")),
                                *(
                                    pct(d["facts"][kind][k])
                                    for k in ("precision", "recall", "f1")
                                ),
                            ]
                        ],
                    ]
                )
                costs = d["costs"]
                pricing.append(
                    [
                        tag,
                        *(num(t[k]) for k in ("input", "cached", "output", "tokens")),
                        t["missing_usage"],
                        num(t["turn_ms"] / 1000, 1),
                        num(t["process_ms"] / 1000, 1),
                        num(costs["tokens"]["per_requirement"], 1),
                        num(costs["tokens"]["per_proof"], 1),
                    ]
                )
            if "comparison" in data:
                v = data["comparison"]
                savings.append(
                    [
                        label,
                        *(
                            pct(v["savings"][k]["total"])
                            for k in (
                                "calls",
                                "attempts",
                                "input",
                                "cached",
                                "output",
                                "tokens",
                                "turn_ms",
                                "process_ms",
                            )
                        ),
                        pct(v["savings"]["tokens"]["per_proof"]),
                    ]
                )
                changes.append(
                    [
                        label,
                        data["A"]["groups"],
                        v["won"],
                        v["lost"],
                        v["proved"]["won"],
                        v["proved"]["lost"],
                        v["new_false_support"],
                        ci(v["delta"]["requirements"]),
                        ci(v["delta"]["proved"]),
                    ]
                )
    return {
        "coverage": table(
            [
                "Выборка",
                "Семейств",
                "Вызовов по плану",
                "Попыток",
                "Отправок",
                "Требований",
                "Отправлено",
                "Завершено",
                "Валидно",
                "Верны с опорой",
            ],
            coverage,
        ),
        "quality": table(
            [
                "Выборка",
                "TP",
                "FP",
                "FN",
                "P",
                "R",
                "F1",
                "TP с опорой",
                "FP",
                "FN",
                "P",
                "R",
                "F1",
            ],
            quality,
        ),
        "decisions": table(
            [
                "Выборка и исход v2",
                "supported",
                "refuted",
                "insufficient",
                "Пропуск",
                "P",
                "R",
                "F1",
                "Macro F1",
            ],
            decisions,
        ),
        "details": table(
            [
                "Серия",
                "Субъект",
                "Роль",
                "Связь",
                "Значение",
                "Ед.",
                "Масштаб",
                "Время",
                "Модальность",
                "Цитата",
                "Адрес",
                "Контекст",
                "Исход",
                "Тех.",
            ],
            details,
        ),
        "changes": table(
            [
                "Выборка",
                "Пар",
                "Выиграно требований",
                "Потеряно",
                "Выиграно фактов",
                "Потеряно",
                "Новые ложные подтверждения",
                "Δ верных, п.п. [95%]",
                "Δ полноты фактов, п.п. [95%]",
            ],
            changes,
        ),
        "pricing": table(
            [
                "Выборка",
                "Вход",
                "В т. ч. кеш",
                "Выход",
                "Токены",
                "Нет счётчика",
                "Ходы, с",
                "Процессы, с",
                "Токенов на требование",
                "На строгий TP",
            ],
            pricing,
        ),
        "savings": table(
            [
                "Выборка",
                "Вызовы",
                "Попытки",
                "Вход",
                "Кеш",
                "Выход",
                "Токены",
                "Время ходов",
                "Процессы",
                "Токены на строгий TP",
            ],
            savings,
        ),
    }


if __name__ == "__main__":
    print("\n\n".join(sections(recalculate(read(RECEIPT))).values()))
