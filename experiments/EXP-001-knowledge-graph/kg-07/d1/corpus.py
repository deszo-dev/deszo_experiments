"""Offline D1 stress corpus. No DB, KG evaluation, source discovery or gold in export."""

import json
from collections import Counter
from pathlib import Path
import sys

from vocabulary import DOMAINS, FAMILIES, branch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
from fixtures.generate import (  # noqa: E402
    Corpus,
    P,
    PRIVATE,
    company,
    encode,
    predicate,
    quantity,
    request,
    sha,
)

DESIGN = json.loads((HERE / "design.json").read_bytes())
SEED = DESIGN["seed"]
VERSION = DESIGN["dataset_version"]
BLIND = HERE / "blind"
USE, OWN = "uses_item", "owns_and_uses"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(*fields):
    return sha(encode([SEED, *fields]))


def immutable(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        require(path.read_bytes() == data, f"refusing to overwrite {path}")
    else:
        with path.open("xb") as file:
            file.write(data)


def jsonl(rows):
    return b"".join(encode(row) + b"\n" for row in rows)


def source_hash(path):
    return sha((ROOT / path).read_bytes().replace(b"\r\n", b"\n"))


# Sampling plan is fixed before review. Each domain has exactly 56 held pairs.
# Vary incompatible attempts; include both suppression and mandatory dispatch.
ATTEMPTS = [
    "expired",
    "backoff",
    "changed",
    "canceled",
    "retry",
    "mismatch",
    "private_attempt",
    "unknown",
    "budget",
    "query_changed",
    "expired",
    "unknown",
]


def scenarios(split, domain):
    plan = (
        ["direct"] * 3
        + ["alias"] * 3
        + ["independent", "count", "known_set", "unit", "unit"]
        + ["member"] * 4
        + ["ancestor"] * 5
        + ["subclass", "r4", "r4"]
        + ["class_negative"] * 2
        + ["negative"] * 3
        + ["stale"] * 3
        + ["conflict", "conflict", "class_conflict", "class_conflict", "unknown_date"]
        + [
            "scope",
            "scope",
            "partial_count",
            "partial_set",
            "missing",
            "reverse",
            "plan",
            "sales",
            "ambiguous",
            "dimension",
            "copies",
            "untrusted",
            "private_fact",
            "private_source",
            "hold",
            "hold_send",
        ]
        + ATTEMPTS[(domain % 3) * 4 : (domain % 3) * 4 + 4]
    )
    require(len(plan) == 56, "allocation")
    order = sorted(range(len(plan)), key=lambda i: digest("case", split, domain, i))
    return [plan[i] for i in order]


def scenario(case_id, b, kind):
    """One small K1 slice. Shared schema helpers only, no D0 rows or oracle."""
    d = Corpus()
    n = "D1" + digest("company", case_id)[:12]
    title = "Учебное предприятие " + n[2:].upper()
    d.put("entities", company(n), kind="company", title=title)
    if kind == "ambiguous":
        d.put("entities", company(n + "b"), kind="company", title=title)
    labels = b["labels"]
    item, other, third, cls, root = labels
    for ident, aliases in labels.items():
        if ident.startswith("class:"):
            d.put("concepts", ident, aliases=aliases, state="approved", version=1)
        else:
            d.put("entities", ident, kind="product", title=aliases[0], aliases=aliases)
    for pred in (USE, OWN, "sells", "measures"):
        d.put(
            "predicates",
            predicate(pred),
            name=pred,
            subject="company",
            version=1,
            object="quantity" if pred == "measures" else "reference",
            qualifiers=["scope"],
        )
    for i, product in enumerate((item, other, third)):
        d.edge(f"{b['id']}-{i + 1}", product, cls)
    d.edge(b["id"] + "-parent", cls, root, "subclass_of")
    d.edge("own-use", predicate(OWN), predicate(USE), "subproperty_of")
    scope = b["scope"]
    salt = int(digest(case_id)[:4], 16)
    day = 1 + salt % 25
    when = f"2026-11-{day:02}T12:00:00Z"
    if kind == "stale":
        when = f"2026-06-{day:02}T12:00:00Z"
    if kind == "unknown_date":
        when = P["time_vectors"]["T31"]
    kw = 100 + salt % 1800
    reading = quantity("kW", kw)
    target = {
        "member": cls,
        "ancestor": root,
        "subclass": root,
        "unit": quantity("MW", f"{kw // 1000}.{kw % 1000:03}".rstrip("0").rstrip(".")),
        "dimension": quantity("kWh", kw),
    }.get(kind, item)
    pred = "measures" if isinstance(target, dict) else USE
    changes = {}
    if kind in ("count", "partial_count"):
        target = "*"
        changes.update(coverage="count", threshold=3 if kind == "partial_count" else 2)
        claim = (
            f"подразделение использует минимум {changes['threshold']} разных продукта"
        )
    elif kind in ("known_set", "partial_set"):
        target = "*"
        required = [item, other] + ([third] if kind == "partial_set" else [])
        changes.update(coverage="known_set", required=required)
        claim = "используются все позиции " + ", ".join(labels[x][0] for x in required)
    elif isinstance(target, dict):
        claim = f"показатель равен {target['value']} {target['unit']}"
    elif target in (cls, root):
        claim = f"используется хотя бы один объект класса «{labels[target][0]}»"
    else:
        claim = f"используется продукт «{labels[item][0]}»"
    question = f"{b['family']} «{title}», {scope}, {claim}?"
    if kind == "ambiguous":
        changes["subject_id"] = "brand:" + n
    if kind in ("copies", "independent"):
        changes["minimum"] = 2
    if kind == "hold_send":
        changes["parts"] = ["A", "B"]
    if kind == "unknown":
        changes["versions"] = {"A": None}
    if kind == "budget":
        changes["budget"] = 0
    q = request(n, target, predicate_id=pred, scope=scope, query=question, **changes)
    q["id"] = sha(encode(q))

    def add(obj=item, verb=USE, area=scope, neg=False, **kwargs):
        serial = len(d.rows["observations"]) + 1
        label = digest("check", case_id, serial)[:16]
        if isinstance(obj, dict):
            phrase = f"измеренное значение {obj['value']} {obj['unit']}"
        else:
            name = labels[obj][int(kind == "alias")]
            if obj in (cls, root):
                phrase = (
                    "не используется ни один объект" if neg else "используется объект"
                )
                phrase += f" класса «{name}»"
            elif verb == OWN:
                phrase = f"подразделение владеет продуктом «{name}» и использует его"
            elif verb == "sells":
                phrase = f"продукт «{name}» продаётся клиентам"
            elif kind == "plan":
                phrase = f"применение продукта «{name}» пока только планируется"
            else:
                phrase = f"продукт «{name}» " + ("не " if neg else "") + "используется"
        at = "дата не указана" if isinstance(when, dict) else when
        text = f"{b['source']} № {label}. {title}. Область «{area}». На момент проверки ({at}) {phrase}."
        d.fact(
            n,
            obj,
            pred=verb,
            neg=neg,
            scope=area,
            date=when,
            text=text,
            label=label,
            **kwargs,
        )

    if kind in ("hold", "hold_send", *ATTEMPTS):
        params = {
            "expired": {"age": 604800},
            "changed": {"version": "v0"},
            "backoff": {"age": 300, "result": "FAILED", "complete": False},
            "retry": {"age": 3600, "result": "FAILED", "complete": False},
            "canceled": {"result": "CANCELLED", "complete": False},
            "mismatch": {"previous": q | {"minimum": 2}},
            "query_changed": {"previous": q | {"query": question + " раньше"}},
            "private_attempt": {"access": PRIVATE, "previous": q | {"access": PRIVATE}},
        }
        if kind != "budget":
            d.attempt(q, **params.get(kind, {}))
            d.rows["attempts"][0]["id"] = "attempt:" + digest(case_id)[:16]
    elif kind in ("independent", "copies"):
        add(origin=case_id + ".1")
        add(origin=case_id + (".1" if kind == "copies" else ".2"))
    elif kind in ("count", "partial_count", "known_set", "partial_set"):
        add()
        add(other)
    elif kind in ("unit", "dimension"):
        add(reading, verb="measures")
    elif kind in ("conflict", "class_conflict"):
        add()
        add(item if kind == "conflict" else root, neg=True)
    elif kind in ("class_negative", "negative"):
        add(root if kind == "class_negative" else item, neg=True)
    elif kind in ("subclass", "reverse"):
        add(cls)
    elif kind == "scope":
        add(area="отдел закупок")
    elif kind == "private_source":
        add(evidence_access=PRIVATE)
    elif kind == "private_fact":
        add(access=PRIVATE)
    elif kind == "plan":
        add(mode="planned")
    elif kind in ("sales", "r4"):
        add(verb="sells" if kind == "sales" else OWN)
    elif kind == "untrusted":
        add(trust=False)
    elif kind == "missing":
        add(other)
    elif kind in (
        "alias",
        "direct",
        "member",
        "ancestor",
        "stale",
        "unknown_date",
        "ambiguous",
    ):
        add()
    else:
        raise ValueError(kind)
    for row in d.rows["entities"] + d.rows["concepts"]:
        row["provenance"] = VERSION
    for row in d.rows["concepts"]:
        row["definition"] = row["aliases"][0]
    for row in d.rows["relations"]:
        row["scope"] = VERSION
    return dict(
        case_id=case_id,
        domain=b["domain"],
        dataset_version=VERSION,
        query=q,
        tables=d.rows,
    )


def records(split):
    require(split in DESIGN["sizes"], "unknown split")
    bundles = sorted(range(len(FAMILIES)), key=lambda i: digest("bundle", i))
    chosen = bundles[:3] if split == "calibration" else bundles[3:]
    for domain_number, domain in enumerate(DOMAINS):
        categories = scenarios(split, domain_number)
        for i in chosen:
            b = branch(domain, i)
            for slot in range(8):
                key = digest("pair", b["id"], slot)[:16]
                kind = categories.pop()
                yield scenario(key, b, kind), kind, b["id"], i


def generate():
    require(DESIGN["protocol_sha256_lf"] == source_hash("PROTOCOL.md"), "protocol")
    require(list(DOMAINS) == DESIGN["domains"], "domain list")
    inputs = [
        "PROTOCOL.md",
        "kg-00/policy.json",
        "kg-00/SEMANTICS.md",
        "kg-07/d1/design.json",
        "kg-07/d1/corpus.py",
        "kg-07/d1/vocabulary.py",
        "fixtures/generate.py",
        "kg-07/d1/blind/README.md",
    ]
    manifest = {
        "dataset_version": VERSION,
        "seed": SEED,
        "files_sha256_lf": {p: source_hash(p) for p in inputs},
        "gates": json.loads((ROOT / "kg-07/plan.json").read_bytes())["d1"],
        "splits": {},
    }
    seen = set()
    for split, size in DESIGN["sizes"].items():
        group = list(records(split))
        cases = sorted((r[0] for r in group), key=lambda r: r["case_id"])
        branches = sorted({r[2] for r in group})
        families = sorted({r[3] for r in group})
        identifiers = {
            row["id"]
            for c in cases
            for key in ("entities", "concepts")
            for row in c["tables"][key]
        } | set(families)
        require(seen.isdisjoint(identifiers), "split leakage")
        seen.update(identifiers)
        for key in ("id", "subject_id"):
            require(
                len({c["query"][key] for c in cases}) == size == len(cases),
                "pair count",
            )
        data = jsonl(cases)
        manifest["splits"][split] = dict(
            sha256=sha(data),
            cases=size,
            branches=branches,
            wording_families=families,
            domains=Counter(c["domain"] for c in cases),
            documents=sum(len(c["tables"]["versions"]) for c in cases),
        )
        immutable(BLIND / f"{split}.jsonl", data)
    immutable(HERE / "preregistered.json", encode(manifest) + b"\n")
    return manifest


if __name__ == "__main__":
    print(generate()["splits"])
