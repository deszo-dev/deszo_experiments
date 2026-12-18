"""No access to labels or lineage. Budget is fixed by the historical selector."""

from collections import Counter
import math
import re
from select_text import select as baseline, terms

FEATURES = ("headings", "neighbours", "subject", "dates", "units", "cells")
UNITS = re.compile(
    r"%|\b(?:тыс|млн|млрд|руб|чел|шт|мин|час|тонн|процент|килограмм)\w*", re.I
)
DATES = re.compile(r"\b(?:19|20)\d{2}\b|\b(?:год|месяц|период|дат)\w*", re.I)


def select(blocks, tasks, subject, omit=None):
    size = len(blocks)
    budget = len(baseline(blocks, tasks))
    if any(b["kind"] == "cell" for b in blocks) and omit != "cells":
        return list(range(size))
    if budget == size:
        return list(range(size))
    heading = {}
    last = 0
    for i, b in enumerate(blocks):
        if b["kind"] == "heading":
            last = i
        else:
            heading[i] = last
    tokens = [terms(b["text"]) for b in blocks]
    df = Counter(w for ts in tokens for w in ts)
    entity = terms(subject)
    ranked = []
    for q in tasks:
        text = q["requirement"]
        query = terms(text)
        scores = {}
        for i, h in heading.items():
            words = tokens[i]
            body = blocks[i]["text"]

            def weight(ts):
                return sum(
                    math.log((size + 1) / (df[w] + 1)) + 1 for w in sorted(query & ts)
                )

            score = weight(words)
            if omit != "headings":
                score += 0.4 * weight(tokens[h])
            if omit != "subject":
                score += 0.35 * len(words & entity)
            if omit != "dates" and DATES.search(text) and DATES.search(body):
                score += 0.65
            if omit != "units" and (UNITS.search(text) or "сколько" in text.casefold()):
                score += 0.9 * bool(UNITS.search(body)) + 0.8 * bool(
                    re.search(r"\d", body)
                )
            scores[i] = score

        def score_at(i):
            bonus = (
                0
                if omit == "neighbours"
                else 0.17 * max(scores.get(i - 1, 0), scores.get(i + 1, 0))
            )
            return scores[i] + bonus

        ranked.append(sorted(heading, key=lambda i: (-score_at(i), i)))
    keep = {0}
    for layer in zip(*ranked):
        for i in layer:
            add = {i} if omit == "headings" else {i, heading[i]}
            if len(keep | add) <= budget:
                keep.update(add)
        if len(keep) >= budget:
            break
    for i in range(size):
        if len(keep) >= budget:
            break
        keep.add(i)
    return sorted(keep)
