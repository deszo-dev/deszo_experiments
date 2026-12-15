"""Independent technical read of the KG07-D1-synthetic/1 blind package.

Run with --held only after freezing this script. Python 3.11+, stdlib only.
"""
import argparse
import json
import unicodedata
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
from decimal import Decimal
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
D1 = HERE.parent.parent
P = json.loads((D1.parents[1] / "kg-00/policy.json").read_bytes())
PINS = {
    "calibration": (144, "34b7df375d8b55f8c419396ffbd7ef78b622b31571da9071e5ee131bf96fd0eb"),
    "held": (336, "9ce3c2f24ee712a1c156b7a952a5a250662518696800ed10dda7a0be1cbb5601"),
}
K = P["snapshots"]["K1"]
parse = datetime.fromisoformat
stats = Counter()


def encode(data):
    s = json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return unicodedata.normalize("NFC", s).encode()


def digest(data):
    return sha256(data).hexdigest()


def current(row, q):
    return (row.get("access", q["access"]) == q["access"]
            and row.get("at", 1) <= q["snapshot"]
            and row.get("recorded_at", K) <= K
            and row.get("state", "approved") == "approved")


def document_ok(ob, body, version, ev, names):
    """Check the byte chain and the actual clause in the localized document."""
    data = version["content"].encode()
    lo, hi = ev["locator"]
    if not (0 <= lo < hi <= len(data) and digest(data) == version["sha256"]
            and digest(data[lo:hi]) == ev["sha256"]):
        stats["invalid_digest_or_bounds"] += 1
        return False
    try:
        txt = data[lo:hi].decode()
    except UnicodeError:
        stats["invalid_utf8"] += 1
        return False
    when = ob["observed_as_of"]["from"] or "дата не указана"
    lead = (f'№ {ob["check_id"]}. {names[body["subject_id"]]["title"]}. '
            f'Область «{body["qualifiers"]["scope"]}». На момент проверки ({when}) ')
    target = body["object"]
    if target["kind"] == "quantity":
        clauses = [f'измеренное значение {target["value"]} {target["unit"]}.']
    else:
        aliases = names[target["id"]]["aliases"]
        template = {
            ("uses_item", "positive", "exact", "asserted_actual"): "продукт «{}» используется.",
            ("uses_item", "negative", "exact", "asserted_actual"): "продукт «{}» не используется.",
            ("uses_item", "positive", "exact", "planned"): "применение продукта «{}» пока только планируется.",
            ("uses_item", "positive", "exists", "asserted_actual"): "используется объект класса «{}».",
            ("uses_item", "negative", "none", "asserted_actual"): "не используется ни один объект класса «{}».",
            ("sells", "positive", "exact", "asserted_actual"): "продукт «{}» продаётся клиентам.",
            ("owns_and_uses", "positive", "exact", "asserted_actual"): "подразделение владеет продуктом «{}» и использует его.",
        }[body["predicate_id"], body["polarity"], body["quantifier"], body["modality"]]
        clauses = [template.format(alias) for alias in aliases]
    for i, clause in enumerate(clauses):
        if txt.endswith(lead + clause):
            stats["readable"] += 1
            stats["alternate_name"] += int(i > 0)
            return True
    stats["unsupported_clause"] += 1
    return False


def valid_time(ob, q):
    support = ob["observed_as_of"]
    if support["precision"] == "unknown":
        return "UNKNOWN_TIME"
    now = parse(q["as_of"])
    lo = now - timedelta(days=P["max_age_days_inclusive"])
    hi = now + timedelta(seconds=1)
    start, stop = map(parse, (support["from"], support["to"]))
    if start >= hi:
        return "NO_MATCH"
    if stop <= lo:
        return "EXPIRED_OBSERVATION"
    if start < lo or stop > hi:
        return "UNKNOWN_TIME"
    return None


def path(start, stop, graph):
    """Reachability only in the approved direction. None differs from zero hops."""
    seen = set()
    todo = deque([(start, [])])
    while todo:
        here, hops = todo.popleft()
        if here == stop:
            return hops
        if here not in seen and len(hops) < P["max_hierarchy_edges"]:
            seen.add(here)
            for edge in graph.get(here, ()):
                todo.append((edge["dst"], hops + [edge]))
    return None


def decision(reason, proof=(), hops=(), rules=(), missing=(), deficit=0, text=""):
    status, gap = {
        "IDENTITY": ("UNRESOLVED", "IDENTITY"),
        "UNKNOWN_TIME": ("UNRESOLVED", "DATE"),
        "EXPIRED_OBSERVATION": ("STALE", "FRESH_EVIDENCE"),
        "DIMENSION": ("MISSING", "FACT"),
        "NO_MATCH": ("MISSING", "FACT"),
        "OPPOSED": ("CONFLICT", "RESOLUTION"),
        "CLASS_CONFLICT": ("CONFLICT", "RESOLUTION"),
        "PREDICATE_CONFLICT": ("CONFLICT", "RESOLUTION"),
        "SET_GAP": ("PARTIAL", "MISSING_MEMBERS"),
        "COUNT_GAP": ("PARTIAL", "COUNT_DEFICIT"),
        "ORIGINS": ("INSUFFICIENT_EVIDENCE", "INDEPENDENT_ORIGIN"),
        "TRUST": ("INSUFFICIENT_EVIDENCE", "VALID_EVIDENCE"),
        "BAD_LOCATOR": ("INSUFFICIENT_EVIDENCE", "VALID_EVIDENCE"),
        "DIRECT_NEGATIVE": ("EXPLICIT_NEGATIVE", None),
        "NONE_EXACT": ("EXPLICIT_NEGATIVE", None),
        "CLASS_NEGATIVE": ("EXPLICIT_NEGATIVE", None),
        **{r: ("SATISFIED", None) for r in ("EXACT", "CLASS", "UNIT_EQ", "KNOWN_SET", "SUBPROPERTY")},
    }[reason]
    rule_of = {"instance_of": "R2", "subclass_of": "R1", "subproperty_of": "R4"}
    applied = [rule_of[e["kind"]] for e in hops] + list(rules)
    assert text and set(applied) <= set(P["allowed_rules"]["B1"])
    return dict(status=status, fact_reason=reason, gap=gap, missing=list(missing), deficit=deficit,
                proof=list(proof), edges=[e["id"] for e in hops], rules=list(dict.fromkeys(applied)),
                need_search=gap is not None, rationale=text)


def compare(body, q, graph):
    """Return mismatch explanation or an admissible path and its signed conclusion."""
    obj, want = body["object"], q["target"]
    if body["subject_id"] != q["subject_id"]:
        return "Подтверждение касается другой организации."
    if body["qualifiers"]["scope"] != q["scope"]:
        return f'В документе указана другая область «{body["qualifiers"]["scope"]}».'
    if body["modality"] != P["default_modality"]:
        return "План применения продукта не подтверждает текущее использование."
    pos = body["polarity"] == "positive"
    src = f'{body["predicate_id"]}@{body["predicate_version"]}'
    dst = f'{q["predicate_id"]}@{q["predicate_version"]}'
    pred = path(src, dst, graph)
    if pred is None or (pred and not pos):
        return f'Утверждение {src} не даёт требуемого {dst}.'
    if obj["kind"] == want["kind"] == "quantity":
        da, a = P["units"][obj["unit"]]
        db, b = P["units"][want["unit"]]
        if da != db:
            return "DIMENSION"
        if Decimal(a) * Decimal(obj["value"]) != Decimal(b) * Decimal(want["value"]):
            return "Показатели одной размерности имеют разные значения."
        return ("UNIT_EQ", [], ["R5"])
    if q["coverage"] != "exists":
        if pos and body["quantifier"] == "exact" and (
                q["coverage"] == "count" or obj["id"] in q["required"]):
            return ("EXACT", pred, [])
        return "Объект не входит в требуемое множество."
    if want == obj:
        if pos:
            return ("SUBPROPERTY" if pred else "EXACT", pred, [])
        return ("NONE_EXACT" if body["quantifier"] == "none" else "DIRECT_NEGATIVE", [], [])
    if pos and want["kind"] == "concept_ref":
        chain = path(obj["id"], want["id"], graph)
        if chain:
            return ("CLASS", pred + chain, ["R3"])
    if not pos and body["quantifier"] == "none":
        chain = path(want["id"], obj["id"], graph)
        if chain:
            return ("CLASS_NEGATIVE", chain, [])
    if body["quantifier"] == "exists":
        return "Назван класс без подтверждения конкретного продукта."
    return f'Указан иной объект {obj["id"]}.'


def assess(q, t):
    assert q["snapshot"] == 1 and q["historical"] is None and q["channel"] == "web"
    assert not t["events"] and not t["certificates"]
    tables = {k: {r["id"]: r for r in rows} for k, rows in t.items()}
    names = {x["id"]: x for x in t["entities"] + t["concepts"] if current(x, q)}
    if names.get(q["subject_id"], {}).get("kind") != "company":
        return decision("IDENTITY", text="Нет однозначного ID юридического лица для заданного имени.")
    graph = defaultdict(list)
    for edge in t["relations"]:
        if current(edge, q) and edge["kind"] in ("instance_of", "subclass_of", "subproperty_of"):
            assert all(x is None for x in edge["valid_time"].values())
            graph[edge["src"]].append(edge)

    failure = set()
    why = "По этому запросу нет доступного подтверждения или явного отрицания."
    eligible = {}
    for ob in t["observations"]:
        a = tables["assertions"][ob["assertion"]]
        b = a["body"]
        ev = tables["evidence"][ob["evidence"]]
        v = tables["versions"][ev["version"]]
        s = tables["sources"][v["source"]]
        if not all(current(x, q) for x in (a, ob, ev, v, s)) or b["access_scope"] != q["access"]:
            stats["outside_scope"] += 1
            continue
        assert all(x is None for x in b["valid_time"].values()) and b["event_at"] is None
        assert digest(P["assertion_namespace"].encode() + b"\0" + encode(b)) == a["id"]
        backed = document_ok(ob, b, v, ev, names)
        match = compare(b, q, graph)
        if isinstance(match, str):
            if match == "DIMENSION":
                failure.add(match)
            else:
                why = match
            continue
        if not backed:
            failure.add("BAD_LOCATOR")
        elif ob["trust"] not in P["evidence"]["admissible"]:
            failure.add("TRUST")
        elif (issue := valid_time(ob, q)):
            failure.add(issue)
        else:
            origins = eligible.setdefault(a["id"], (b, match, {}))[2]
            origins.setdefault(s["origin"], ob["check_id"])

    pos, neg = [], []
    for b, (reason, hops, rules), by_origin in eligible.values():
        if len(by_origin) < q["minimum"]:
            failure.add("ORIGINS")
            continue
        checks = list(by_origin.values())[:q["minimum"]]
        group = pos if b["polarity"] == "positive" else neg
        group.append((b, reason, checks, hops, rules))

    for bp, _, cp, hp, _ in pos:
        for bn, _, cn, hn, _ in neg:
            narrow = [e for e in hp if e["kind"] == "subproperty_of"]
            guard = path(bp["object"]["id"], bn["object"]["id"], graph)
            if guard is not None:
                code = "PREDICATE_CONFLICT" if narrow else "CLASS_CONFLICT" if guard else "OPPOSED"
                detail = {
                    "OPPOSED": "Две прямые записи дают противоположные ответы по одному продукту.",
                    "CLASS_CONFLICT": "Продукт входит в класс, для которого явно отрицается использование.",
                    "PREDICATE_CONFLICT": "Из владения с использованием следует использование, которое другая запись отрицает.",
                }
                return decision(code, cp + cn, narrow + guard, text=detail[code])

    if pos and q["coverage"] in ("count", "known_set"):
        seen = {b["object"]["id"]: checks for b, _, checks, _, _ in pos}
        checks = [item for group in seen.values() for item in group]
        if q["coverage"] == "count":
            short = max(0, q["threshold"] - len(seen))
            return decision("COUNT_GAP" if short else "EXACT", checks, deficit=short,
                            text=f'Различных подтверждённых продуктов {len(seen)}, требуется {q["threshold"]}.')
        missing = [key for key in q["required"] if key not in seen]
        return decision("SET_GAP" if missing else "KNOWN_SET", checks, missing=missing,
                        text=f'Подтверждено {len(seen)} из {len(q["required"])} перечисленных продуктов.')

    if pos or neg:
        b, why_ok, checks, hops, rules = (pos or neg)[0]
        obj = b["object"]
        example = obj.get("id", "")
        if why_ok == "UNIT_EQ":
            explanation = (f'{obj["value"]} {obj["unit"]} равны '
                           f'{q["target"]["value"]} {q["target"]["unit"]} после пересчёта.')
        else:
            explanation = {
                "EXACT": f'Подтверждено использование {example} в области «{q["scope"]}». Независимых источников {len(checks)}.',
                "CLASS": f'Наблюдение по {example} подтверждает наличие в классе {q["target"]["id"]} по утверждённой цепочке.',
                "SUBPROPERTY": f'Для {example} явно указано владение с использованием. Допустим переход к использованию.',
                "CLASS_NEGATIVE": f'Общее отрицание для {example} охватывает объект запроса по цепочке включения.',
                "DIRECT_NEGATIVE": f'Документ прямо отрицает использование {example} в нужной области.',
                "NONE_EXACT": f'Прямо отрицается использование любого объекта класса {example}.',
            }[why_ok]
        return decision(why_ok, checks, hops, rules, text=explanation)

    for reason, description in (
        ("UNKNOWN_TIME", "Даты наблюдения недостаточно для проверки окна свежести."),
        ("EXPIRED_OBSERVATION", "Дата наблюдения предшествует началу окна в 90 суток."),
        ("ORIGINS", f'Число независимых первоисточников меньше требуемого порога {q["minimum"]}.'),
        ("BAD_LOCATOR", "По заданной привязке не удалось подтвердить фрагмент первоисточника."),
        ("TRUST", "Подтверждение не прошло обязательную прямую проверку."),
        ("DIMENSION", "Мощность и энергия имеют разные размерности."),
    ):
        if reason in failure:
            return decision(reason, text=description)
    return decision("NO_MATCH", text=why)


def reuse(q, a):
    key = {k: q[k] for k in (
        "access", "as_of", "catalog", "coverage", "historical", "minimum", "predicate_id",
        "predicate_version", "required", "scope", "subject_id", "target", "threshold")}
    key.update(modality=P["default_modality"], ontology=P["ontology"], polarity="positive",
               policy=P["revision"], rules=P["ruleset"])
    fp = digest(encode(["web:v1", q["query"], q["language"], "RU", "default", "rank:v1"]))
    age = (parse(K) - parse(a["finished"])).total_seconds()
    if key != a["key"] or a["subject"] != q["subject_id"] or a["source"] != a["part"]:
        return "SEND", "ATTEMPT_MISMATCH"
    if (a["fingerprint"] != fp or a["bounds"] != [0, 10]
            or any(q[k] != a[k] for k in ("channel", "language", "query"))):
        return "SEND", "QUERY_MISMATCH"
    if a["outcome"] == "FAILED":
        if 0 <= age < P["search"]["retry_backoff_seconds"]:
            return "DEFER_RETRY", "BACKOFF"
        return "SEND", "RETRY"
    if not a["completed"] or a["result"] != "NOT_FOUND_WITHIN_SCOPE":
        return "SEND", "INCOMPLETE_ATTEMPT"
    if not 0 <= age < P["search"]["attempt_ttl_seconds"]:
        return "SEND", "TTL_EXPIRED"
    version = q["versions"].get(a["part"])
    if not version or not a["version"]:
        return "SEND", "VERSION_UNKNOWN"
    if version != a["version"]:
        return "SEND", "VERSION_CHANGED"
    return "HOLD", "REUSE_ATTEMPT"


def complete(row):
    q, t = row["query"], row["tables"]
    result = assess(q, t)
    result.update(case_id=row["case_id"], parts=[], dispatch="NONE", reason=result["fact_reason"])
    if not result["need_search"]:
        return result
    for key in q["parts"]:
        visible = [a for a in t["attempts"] if a["part"] == key and current(a, q)]
        assert len(visible) <= 1
        action, reason = "SEND", result["fact_reason"]
        attempt = None
        if reason == "IDENTITY":
            action = "DEFER_LOCAL"
        elif visible:
            attempt = visible[0]["id"]
            action, reason = reuse(q, visible[0])
        if action == "SEND" and q["budget"] == 0:
            action, reason = "DEFER_BUDGET", "BUDGET"
        result["parts"].append(dict(part=key, action=action, reason=reason, attempt=attempt))
    actions = [p["action"] for p in result["parts"]]
    if len(actions) == 1:
        dispatch = actions[0]
        if dispatch in ("SEND", "HOLD"):
            dispatch += "_" + q["parts"][0]
        result.update(dispatch=dispatch, reason=result["parts"][0]["reason"])
    else:
        assert actions == ["HOLD", "SEND"] and q["parts"] == ["A", "B"]
        result.update(dispatch="SEND_B", reason="REUSE_A_ONLY")
    appendix = {
        "REUSE_ATTEMPT": "Полная попытка по этой версии ещё действует.",
        "REUSE_A_ONLY": "Повторно используется только часть A, остаётся проверить B.",
        "TTL_EXPIRED": "С завершения прошло не менее семи суток.",
        "BACKOFF": "После ошибки ещё не прошёл час.",
        "RETRY": "После ошибки уже можно повторить запрос.",
        "ATTEMPT_MISMATCH": "Параметры ранее проверенного условия отличаются.",
        "QUERY_MISMATCH": "Условия веб-запроса отличаются.",
        "INCOMPLETE_ATTEMPT": "Завершение проверки части не подтверждено.",
        "VERSION_UNKNOWN": "Неизменность версии не установлена.",
        "VERSION_CHANGED": "Версия изменилась.",
        "BUDGET": "Доступный бюджет исчерпан.",
    }
    if result["reason"] in appendix:
        result["rationale"] += " " + appendix[result["reason"]]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--held", action="store_true")
    name = "held" if parser.parse_args().held else "calibration"
    n, pin = PINS[name]
    raw = (D1 / "blind" / f"{name}.jsonl").read_bytes()
    assert digest(raw) == pin
    rows = [json.loads(line) for line in raw.splitlines()]
    assert len(rows) == len({r["case_id"] for r in rows}) == n
    labels = []
    for row in rows:
        try:
            result = complete(row)
        except Exception:
            print("inspect", row["case_id"])
            raise
        proof = result["proof"]
        assert set(proof) <= {ob["check_id"] for ob in row["tables"]["observations"]}
        assert bool(proof) == (result["status"] in ("SATISFIED", "EXPLICIT_NEGATIVE", "CONFLICT", "PARTIAL"))
        assert result["need_search"] == bool(result["parts"]) == (result["status"] not in P["search"]["covered_statuses"])
        labels.append(result)
    payload = b"".join(encode(x) + b"\n" for x in labels)
    print(name, n, "documents", stats, "sha256", digest(payload))
    for k in ("status", "fact_reason", "dispatch", "reason"):
        print(k, Counter(x[k] for x in labels))
    if name == "held":
        print("first three", [r["case_id"] for r in rows[:3]])
        target = HERE.parent / "second.jsonl"
        if target.exists():
            assert target.read_bytes() == payload
        else:
            target.write_bytes(payload)


if __name__ == "__main__":
    main()
