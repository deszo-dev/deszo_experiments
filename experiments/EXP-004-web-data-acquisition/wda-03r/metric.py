"""WDA-03 definitions for the standalone laboratory scorer."""


def distance(a, b):
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    costs = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        row = [i]
        for j, y in enumerate(b, 1):
            row.append(min(row[-1] + 1, costs[j] + 1, costs[j - 1] + int(x != y)))
        costs = row
    return costs[-1]


def match(a, b):
    if any(
        a.get(k) != b.get(k)
        for k in ("kind", "text", "pos", "span", "path", "page", "target", "href")
    ):
        return False
    if "box" not in b:
        return "box" not in a
    x, y, w, h = a["box"]
    l, t, r, d = b["box"]
    overlap = max(0, min(w, r) - max(x, l)) * max(0, min(h, d) - max(y, t))
    union = (w - x) * (h - y) + (r - l) * (d - t) - overlap
    return union > 0 and overlap / union >= 0.8


def counts(actual, expected, match_fn):
    left = list(expected)
    tp = 0
    for a in actual:
        for i, g in enumerate(left):
            if match_fn(a, g):
                tp += 1
                left.pop(i)
                break
    return tp, len(actual) - tp, len(left)


def same_pair(a, b):
    return match(a[0], b[0]) and match(a[1], b[1])


def f1(d, prefix):
    t, f, n = [d[prefix + "_" + k] for k in ("tp", "fp", "fn")]
    return 2 * t / (2 * t + f + n) if t + f + n else None
