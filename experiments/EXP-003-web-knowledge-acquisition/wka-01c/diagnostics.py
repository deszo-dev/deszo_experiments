"""Leave-family-out attacks on every *serialized* view. No block text is used."""

from collections import Counter, defaultdict
import random
import re
import math
from common import check, dump
from attacks import VIEWS, projection, vector, hidden, old_rule, number
from feasibility import LABELS

PHRASE = "головной организации без дочерних обществ"
SEED = 20261216
RUNS = 999


def project(packet, t, kind):
    v = projection(packet, t, kind)
    if kind == "meta":
        v["blocks"] = [dict(id=b["id"], kind=b["kind"]) for b in packet["blocks"]]
    if isinstance(v, dict):
        check(all("text" not in b for b in v["blocks"]), "body leak")
    return v


def explicit(view, goal):
    if goal == "number":
        return old_rule(view, False)
    if isinstance(view, dict) and "ids" in view:
        return old_rule(view, True)
    if isinstance(view, dict):
        text = next(
            t["requirement"] for t in view["tasks"] if t["id"] == view["target"]
        )
    else:
        text = view if isinstance(view, str) else view[0]
    return "insufficient" if PHRASE in text else "supported"


def descriptors(packet, t):
    ids = [v["id"] for v in packet["tasks"]]
    text = packet["tasks"][ids.index(t)]["requirement"]
    matches = re.findall(r"\b(?:19|20)\d\d(?:-\d\d-\d\d)?", text)
    prop = re.search(r"равен (\d+)(?:[.,](\d+))?", text)
    words = re.findall("[а-яёa-z]+", text.casefold())
    # Coarse bands only. Never publish literal questions, exact dates, or identifiers.
    heads = "кто когда где сколько как какой какая какие каков какова верно подтверждено".split()
    head = words[0] if words and words[0] in heads else "other"
    if PHRASE in text:
        head = "parent"
    return dict(
        form=head,
        period=(
            "half"
            if any(x.endswith("06-30") for x in matches)
            else "year" if matches else "none"
        ),
        scope=(
            "parent"
            if PHRASE in text
            else "group" if "группы" in text else "unspecified"
        ),
        scale=next(
            (s for s in ("тыс", "млн", "млрд", "процент") if s in text), "other"
        ),
        format=(
            ("decimal" if prop[2] else "integer") + str(len(prop[1]))
            if prop
            else "other"
        ),
        position=str(ids.index(t)),
        length=str(len(text) // 20 * 20),
        source=(
            "balance"
            if any(b["kind"] == "cell" for b in packet["blocks"])
            else "article"
        ),
        kinds="+".join(sorted({b["kind"] for b in packet["blocks"]})),
        id_parity=str(int(t[:2], 16) % 2),
        block_parity=str(int(packet["blocks"][0]["id"][:2], 16) % 2),
    )


def examples(docs, packets):
    index = {j["id"]: (d, j) for d in docs for j in d["jobs"]}
    rows = defaultdict(list)
    for calls in packets.values():
        for mode, ps in calls.items():
            for p in ps:
                for task in p["tasks"]:
                    t = task["id"]
                    d, j = index[t]
                    views = {v: project(p, t, v) for v in VIEWS}
                    rows[j["series"], mode].append(
                        dict(
                            part=d["split"],
                            family=d["family"],
                            outcome=j["outcome"],
                            number=hidden(j),
                            views=views,
                            features={v: vector(x) for v, x in views.items()},
                            fields=descriptors(p, t),
                        )
                    )
    return rows


def structural(rows):
    """Flag exact binary channels and repeated deterministic wording in mixed labels."""
    flags = []
    labels = {r["outcome"] for r in rows}
    if len(labels) <= 1:
        return ["constant_class"] if labels else []
    for key in ("id_parity", "block_parity", "scope", "form"):
        counts = defaultdict(Counter)
        for r in rows:
            counts[r["fields"][key]][r["outcome"]] += 1
        if len(counts) < 2:
            continue
        if key.endswith("parity"):
            if all(len(c) == 1 for c in counts.values()):
                flags.append(key)
        elif any(len(c) == 1 and sum(c.values()) >= 2 for c in counts.values()):
            flags.append(key)
    return flags


def prepare_metrics(docs, packets):
    hist = []
    freq = []
    for (s, m), rows in sorted(examples(docs, packets).items()):
        for part in ("dev", "closed"):
            section = [r for r in rows if r["part"] == part]
            if not section:
                continue
            flags = structural(section)
            counts = defaultdict(Counter)
            for r in section:
                for k, val in r["fields"].items():
                    counts[k, val][r["outcome"]] += 1
            for (field, bucket), counter in sorted(counts.items()):
                freq.append(
                    dict(
                        series=s,
                        part=part,
                        mode=m,
                        field=field,
                        bucket=bucket,
                        **{y: counter[y] for y in LABELS}
                    )
                )
            for goal in ("outcome", "number"):
                sub = [r for r in section if r[goal] is not None]
                preds = defaultdict(list)
                for r in sub:
                    train = [
                        x
                        for x in rows
                        if x["part"] == "dev"
                        and x["family"] != r["family"]
                        and x[goal] is not None
                    ]
                    mode = Counter(x[goal] for x in train).most_common(1)
                    for v in VIEWS:
                        view = r["views"][v]
                        f = r["features"][v]

                        def score(x):
                            z = x["features"][v]
                            return len(z & f) / math.sqrt(max(1, len(f) * len(z)))

                        nearest = max(train, key=score)[goal] if train else None
                        rule = explicit(view, goal)
                        visible = shown_numbers(view) if goal == "number" else set()
                        for method, val in [
                            ("mode", mode[0][0] if mode else None),
                            ("nearest", nearest),
                            ("rule", rule),
                        ]:
                            preds[v, method].append(None if val in visible else val)
                for (v, method), guess in preds.items():
                    byfam = defaultdict(lambda: [0, 0, 0])
                    matrix = Counter()
                    for r, x, base in zip(sub, guess, preds[v, "mode"], strict=True):
                        actual = r[goal]
                        a = byfam[r["family"]]
                        a[0] += 1
                        a[1] += int(actual == x)
                        a[2] += int(actual == base)
                        if goal == "outcome":
                            matrix[actual + "/" + (x or "abstain")] += 1
                    hist.append(
                        dict(
                            series=s,
                            part=part,
                            mode=m,
                            goal=goal,
                            view=v,
                            method=method,
                            clusters=sorted(byfam.values()),
                            abstain=guess.count(None),
                            matrix=dict(matrix),
                            flags=flags if goal == "outcome" else [],
                        )
                    )
    return hist, freq


def shown_numbers(view):
    # Hexadecimal aliases are not answers offered to the reader.
    if isinstance(view, dict):
        text = " ".join(t["requirement"] for t in view.get("tasks", []))
    else:
        text = dump(view).decode()
    return {number(x) for x in re.findall(r"\d+(?:[.,]\d+)?", text)}


def resample(clusters):
    rng = random.Random(SEED)
    n = sum(x for x, h, b in clusters)
    diff = sum(h - b for x, h, b in clusters)
    rates = []
    extreme = 0
    for _ in range(RUNS):
        sample = rng.choices(clusters, k=len(clusters))
        rates.append(sum(h for x, h, b in sample) / sum(x for x, h, b in sample))
        extreme += (
            sum((h - b) if rng.getrandbits(1) else (b - h) for x, h, b in clusters)
            >= diff
        )
    rates.sort()
    return dict(
        n=n,
        hits=sum(h for x, h, b in clusters),
        families=len(clusters),
        gain=round(diff / n, 6),
        lo95=round(rates[24], 6),
        hi95=round(rates[974], 6),
        p=(1 + extreme) / (1 + RUNS),
    )


def statistics(hist):
    rows = []
    families = defaultdict(list)
    for x in hist:
        m = resample(x["clusters"])
        if x["method"] == "mode":
            m["p"] = None
        counts = {
            a
            + "_"
            + b: x["matrix"].get(a + "/" + b, 0) if x["goal"] == "outcome" else None
            for a in LABELS
            for b in (*LABELS, "abstain")
        }
        r = {
            k: x[k]
            for k in ("series", "part", "mode", "goal", "view", "method", "abstain")
        }
        r.update(**m, p_holm=None, signal=False, flags="|".join(x["flags"]), **counts)
        rows.append(r)
        if m["p"] is not None:
            families[x["series"], x["part"], x["goal"]].append(r)
    for group in families.values():
        adj = 0
        for i, r in enumerate(sorted(group, key=lambda r: r["p"])):
            adj = max(adj, min(1, r["p"] * (len(group) - i)))
            r["p_holm"] = round(adj, 6)
            r["signal"] = r["gain"] >= 0.10 and r["p"] <= 0.05
    return rows
