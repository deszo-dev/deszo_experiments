"""D3 side experiment. Rank names only. No path from ranking into decisions."""

from collections import Counter
from math import sqrt
import re
from statistics import median
from time import perf_counter_ns

from fixtures.generate import encode
from harness.check import rate, require

# Shared aliases and short names are intentional. None means do not resolve.
NAMES = {
    "erp": ["1С:ERP", "система планирования ресурсов", "управление"],
    "finance": ["1С:Бухгалтерия", "бухгалтерский учёт"],
    "trade": ["1С:Управление торговлей", "торговля"],
    "warehouse": ["складской учёт", "управление складом"],
    "logistics": ["транспортная логистика", "управление перевозками"],
    "cnc": ["управление станком", "управление", "станок с ЧПУ"],
    "milling": ["фрезерный станок", "пятиосевой фрезерный центр"],
    "lathe": ["токарный станок", "токарный центр"],
}
CASES = [
    ("1с:ERP", "erp"),
    ("1С:Бухгалтерия", "finance"),
    ("торговля", "trade"),
    ("складской учёт", "warehouse"),
    ("транспортная логистика", "logistics"),
    ("станок с ЧПУ", "cnc"),
    ("фрезерный станок", "milling"),
    ("токарный центр", "lathe"),
    ("планирования ресурсов", "erp"),
    ("учёт бухгалтерский", "finance"),
    ("торговлей управление", "trade"),
    ("автоматизация склада складской учёт", "warehouse"),
    ("логистика транспортная", "logistics"),
    ("ЧПУ станок", "cnc"),
    ("пятиосевой центр", "milling"),
    ("центр токарный", "lathe"),
    ("1С:EPR", "erp"),
    ("бухгалерия", "finance"),
    ("торговя", "trade"),
    ("складскй учет", "warehouse"),
    ("логистка", "logistics"),
    ("станкомм", "cnc"),
    ("фрезернй", "milling"),
    ("токрный", "lathe"),
    ("управление", None),
    ("станок", None),
    ("учёт", None),
    ("центр", None),
    ("облачная платформа", None),
    ("обслуживание склада", None),
]


def features(s, mode):
    s = s.casefold()
    if mode == "alias":
        return Counter([s])
    if mode == "tokens":
        return Counter(re.findall(r"\w+", s))
    return Counter(s[i : i + 3] for i in range(len(s) - 2))


def similarity(a, b):
    denom = sqrt(sum(x * x for x in a.values()) * sum(y * y for y in b.values()))
    return sum(x * b[k] for k, x in a.items()) / denom if denom else 0


def rank(index, phrase, mode):
    q = features(phrase, mode)
    scores = {
        k: max(similarity(q, entry) for entry in aliases)
        for k, aliases in index.items()
    }
    positive = sorted(
        (k for k in scores if scores[k] > 0), key=lambda k: (-scores[k], k)
    )
    unique = bool(positive) and (
        len(positive) == 1 or scores[positive[0]] > scores[positive[1]]
    )
    return dict(top=positive[:3], suggestion=positive[0] if unique else None)


def evaluate(saved=None):
    out = {}
    for mode in ("alias", "tokens", "trigrams"):
        start = perf_counter_ns()
        index = {k: [features(s, mode) for s in v] for k, v in NAMES.items()}
        build_ns = perf_counter_ns() - start
        rows = []
        for i, (phrase, target) in enumerate(CASES):
            start = perf_counter_ns()
            item = rank(index, phrase, mode)
            ns = perf_counter_ns() - start
            if saved is not None:
                ns = saved[mode]["rows"][i]["ns"]
            require(type(ns) is int and ns >= 0, "candidate clock")
            rows.append(dict(phrase=phrase, gold=target, ns=ns, **item))
        if saved is not None:
            build_ns = saved[mode]["build_ns"]
        require(type(build_ns) is int and build_ns >= 0, "index clock")
        known = [r for r in rows if r["gold"]]
        chosen = [r for r in rows if r["suggestion"]]
        out[mode] = dict(
            build_ns=build_ns,
            index_bytes=len(encode(index)),
            median_ns=median(r["ns"] for r in rows),
            recall={
                str(k): rate(sum(r["gold"] in r["top"][:k] for r in known), len(known))
                for k in (1, 3)
            },
            precision=rate(
                sum(r["suggestion"] == r["gold"] for r in chosen), len(chosen)
            ),
            unsafe_suggestions=sum(r["gold"] is None for r in chosen),
            rows=rows,
        )
    if saved is not None:
        require(encode(out) == encode(saved), "candidate replay")
    return out
