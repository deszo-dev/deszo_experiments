"""Independent technical D1 pass for the blind synthetic package. Standard library only."""

import argparse
import hashlib
import json
import re
import unicodedata
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path

HERE = Path(__file__).resolve().parent
BLIND = HERE.parents[1] / "blind"
P = json.loads((HERE.parents[3] / "kg-00/policy.json").read_bytes())
PINS = {
    "calibration": (
        "34b7df375d8b55f8c419396ffbd7ef78b622b31571da9071e5ee131bf96fd0eb",
        144,
    ),
    "held": ("9ce3c2f24ee712a1c156b7a952a5a250662518696800ed10dda7a0be1cbb5601", 336),
}
EDGE = dict(instance_of="R2", subclass_of="R1", subproperty_of="R4")
DATE = datetime.fromisoformat
MISSING = "MISSING"


def canonical(obj):
    return unicodedata.normalize(
        "NFC",
        json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")),
    ).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def has_support(fragment, claim, when, index):
    # Controlled prose. Require the company, scope, object/alias and claim in the cited bytes.
    text = fragment.casefold().replace("ё", "е")

    def mentions(word):
        return word.casefold().replace("ё", "е") in text

    if not mentions(index["entities"][claim["subject_id"]]["title"]) or not mentions(
        claim["qualifiers"]["scope"]
    ):
        return False
    if when["from"] and not mentions(when["from"][:10]):
        return False
    obj = claim["object"]
    if obj["kind"] == "quantity":
        return (
            mentions(obj["unit"])
            and re.search(r"(?<!\d)" + re.escape(obj["value"]) + r"(?!\d)", text)
            is not None
        )
    key = "concepts" if obj["kind"] == "concept_ref" else "entities"
    spec = index[key][obj["id"]]
    terms = [spec.get("title", spec.get("definition")), *spec.get("aliases", [])]
    if not any(mentions(term) for term in terms if term):
        return False
    if claim["modality"] == "planned":
        return "план" in text or "намеч" in text
    if claim["predicate_id"] == "sells":
        return "прода" in text
    if claim["predicate_id"] == "owns_and_uses" and "владе" not in text:
        return False
    if claim["predicate_id"] in ("owns_and_uses", "uses_item"):
        if not any(
            stem in text
            for stem in ("использ", "примен", "эксплуат", "работа", "задейств")
        ):
            return False
        negative = bool(
            re.search(
                r"\bне\s+(?:использ|примен|эксплуат|задейств)|\bни\s+одн|\bотсутств",
                text,
            )
        )
        if negative != (claim["polarity"] == "negative"):
            return False
    return True


def evidence(obs, row, index, q):
    ev = index["evidence"][obs["evidence"]]
    version = index["versions"][ev["version"]]
    source = index["sources"][version["source"]]
    if source["access"] != q["access"] or obs["at"] > q["snapshot"]:
        return "hidden", None
    body = row["body"]
    ref = sha(P["assertion_namespace"].encode() + b"\0" + canonical(body))
    content = version["content"].encode()
    lo, hi = ev["locator"]
    fragment = content[lo:hi]
    if not (
        0 <= lo < hi <= len(content)
        and ref == row["id"]
        and sha(content) == version["sha256"]
        and sha(fragment) == ev["sha256"]
        and sha(canonical([source["id"], version["sha256"]])) == version["id"]
        and sha(canonical([version["id"], ev["locator"], ev["sha256"]])) == ev["id"]
        and sha(canonical(["D0", obs["check_id"], row["id"], ev["id"]])) == obs["id"]
    ):
        return "BAD_LOCATOR", None
    stamp = obs["observed_as_of"]
    if obs["trust"] not in P["evidence"]["admissible"] or not has_support(
        fragment.decode(), body, stamp, index
    ):
        return "TRUST", None
    if stamp["precision"] == "unknown":
        return "UNKNOWN_TIME", None
    start, end = DATE(stamp["from"]), DATE(stamp["to"])
    day = DATE(q["as_of"])
    lo, hi = (
        day - timedelta(days=P["max_age_days_inclusive"]),
        day + timedelta(seconds=1),
    )
    if start >= hi:
        return "future", None
    valid = body["valid_time"]
    if valid["from"] and valid["from"]["from"] and DATE(valid["from"]["from"]) > day:
        return "future", None
    if valid["to"] and valid["to"]["to"] and DATE(valid["to"]["to"]) <= hi:
        return "future", None
    if end <= lo:
        return "EXPIRED_OBSERVATION", None
    if start < lo or end > hi:
        return "UNKNOWN_TIME", None
    return "ok", source.get("origin")


def path(family, target, graph):
    if family == target:
        return []
    todo = deque([(family, [])])
    seen = {family}
    while todo:
        head, prefix = todo.popleft()
        if len(prefix) >= P["max_hierarchy_edges"]:
            continue
        for edge in graph[head]:
            tail = edge["dst"]
            if tail == target:
                return [*prefix, edge]
            if tail not in seen:
                seen.add(tail)
                todo.append((tail, [*prefix, edge]))
    return None


def amount(value):
    dim, scale = P["units"][value["unit"]]
    return dim, Decimal(value["value"]) * Decimal(scale)


def search(q, tables, out):
    reason = out["fact_reason"]
    out.update(
        need_search=out["status"] not in P["search"]["covered_statuses"],
        dispatch="NONE",
        reason=reason,
        parts=[],
    )
    if not out["need_search"]:
        return
    key = {
        k: q[k]
        for k in (
            "subject_id",
            "predicate_id",
            "predicate_version",
            "scope",
            "target",
            "as_of",
            "access",
            "minimum",
            "coverage",
            "threshold",
            "required",
            "historical",
            "catalog",
        )
    }
    key.update(
        policy=P["revision"],
        ontology=P["ontology"],
        rules=P["ruleset"],
        modality=P["default_modality"],
        polarity="positive",
    )
    fingerprint = sha(
        canonical(["web:v1", q["query"], q["language"], "RU", "default", "rank:v1"])
    )
    clock = DATE(P["snapshots"][f"K{q['snapshot']}"])

    def action(part, prior):
        if reason == "IDENTITY":
            return "DEFER_LOCAL", "IDENTITY"
        if prior:
            elapsed = (clock - DATE(prior["finished"])).total_seconds()
            if (
                prior["key"] != key
                or prior["channel"] != q["channel"]
                or prior["source"] != part[0]
            ):
                return "SEND", "ATTEMPT_MISMATCH"
            if (
                prior["fingerprint"] != fingerprint
                or prior["bounds"] != [0, 10]
                or prior["query"] != q["query"]
            ):
                return "SEND", "QUERY_MISMATCH"
            if prior["result"] == "FAILED":
                if 0 <= elapsed < P["search"]["retry_backoff_seconds"]:
                    return "DEFER_RETRY", "BACKOFF"
                return "SEND", "RETRY"
            if not prior["completed"] or prior["outcome"] != "NOT_FOUND_WITHIN_SCOPE":
                return "SEND", "INCOMPLETE_ATTEMPT"
            if not 0 <= elapsed < P["search"]["attempt_ttl_seconds"]:
                return "SEND", "TTL_EXPIRED"
            if not q["versions"].get(part) or not prior["version"]:
                return "SEND", "VERSION_UNKNOWN"
            if q["versions"][part] != prior["version"]:
                return "SEND", "VERSION_CHANGED"
            return "HOLD", "REUSE_ATTEMPT"
        return "SEND", reason

    for part in q["parts"]:
        eligible = [
            a
            for a in tables["attempts"]
            if a["subject"] == q["subject_id"]
            and a["part"] == part
            and a["at"] <= q["snapshot"]
            and a["access"] == q["access"]
        ]
        prior = max(eligible, key=lambda a: a["finished"], default=None)
        todo, why = action(part, prior)
        if todo == "SEND" and not q["budget"]:
            todo, why = "DEFER_BUDGET", "BUDGET"
        out["parts"].append(
            dict(
                part=part,
                attempt=prior["id"] if prior else None,
                action=todo,
                reason=why,
            )
        )
    choices = out["parts"]
    sent = "".join(a["part"] for a in choices if a["action"] == "SEND")
    if sent:
        out["dispatch"] = "SEND_" + sent
    elif all(a["action"] == "HOLD" for a in choices):
        out["dispatch"] = "HOLD_" + "".join(a["part"] for a in choices)
    else:
        out["dispatch"] = next(
            a["action"] for a in choices if a["action"].startswith("DEFER")
        )
    out["reason"] = (
        "REUSE_A_ONLY"
        if sent == "B" and choices[0]["action"] == "HOLD"
        else choices[0]["reason"]
    )


DETAIL = {
    "EXACT": "Прямые свидетельства подтверждают использование в заданной области.",
    "KNOWN_SET": "Для всех перечисленных объектов хватает независимых свидетельств.",
    "UNIT_EQ": "После пересчёта в общую единицу величины и размерности совпали.",
    "CLASS": "Используемый продукт относится к целевому классу по утверждённому пути.",
    "SUBPROPERTY": "Владение с использованием влечёт использование по разрешённому переходу.",
    "DIRECT_NEGATIVE": "Документ прямо отрицает использование указанного продукта в этой области.",
    "CLASS_NEGATIVE": "Документ отрицает использование всего класса, включая запрошенный объект.",
    "NONE_EXACT": "Документ исключает любой объект запрошенного класса.",
    "IDENTITY": "В реестре нет однозначной привязки к юридическому лицу. Сходства названий недостаточно.",
    "UNKNOWN_TIME": "Не установлено, что дата наблюдения целиком попадает в окно свежести.",
    "NO_MATCH": "Доступные записи не подтверждают требуемое использование.",
    "DIMENSION": "Мощность и энергия имеют разные размерности, поэтому одинаковое число не подтверждает запрос.",
    "EXPIRED_OBSERVATION": "Наблюдение старше допустимых 90 суток. Дата загрузки его не обновляет.",
    "ORIGINS": "Независимых первоисточников меньше требуемого минимума. Повторы не увеличивают число подтверждений.",
    "TRUST": "Не хватает допустимых прямых подтверждений из документа.",
    "BAD_LOCATOR": "Проверка байтов фрагмента или привязки к документу не прошла.",
    "OPPOSED": "Прямое подтверждение и прямое отрицание относятся к одному объекту и области.",
    "CLASS_CONFLICT": "Один источник подтверждает использование, другой исключает весь содержащий объект класс.",
    "PREDICATE_CONFLICT": "Положительное следствие узкого предиката противоречит прямому отрицанию.",
    "COUNT_GAP": "Подтверждено меньше разных объектов, чем требуется.",
    "SET_GAP": "Документы охватывают лишь часть обязательного списка.",
}
ATTEMPT = {
    "REUSE_A_ONLY": "У A есть пригодная проверка, B ещё нужно запросить.",
    "REUSE_ATTEMPT": "Совместимая завершённая проверка действует, версия подтверждена.",
    "TTL_EXPIRED": "Семидневный срок прежней проверки истёк.",
    "QUERY_MISMATCH": "Параметры предыдущей выдачи расходятся с запросом.",
    "ATTEMPT_MISMATCH": "Предыдущая проверка не покрывает условия требования.",
    "RETRY": "Ошибка допускает повторную отправку.",
    "BACKOFF": "После сбоя ещё не прошёл час.",
    "INCOMPLETE_ATTEMPT": "Предыдущая попытка не подтвердила полноту.",
    "VERSION_CHANGED": "Версия источника изменилась.",
    "VERSION_UNKNOWN": "Неизменность источника не подтверждена.",
    "BUDGET": "Отправка отложена из-за нулевого бюджета.",
}


def assess(case):
    t = case["tables"]
    q = case["query"]
    idx = {k: {x["id"]: x for x in rows} for k, rows in t.items()}

    def result(
        status,
        why,
        gap=None,
        items=(),
        edges=(),
        more=(),
        missing=None,
        deficit=0,
        note=None,
    ):
        out = dict(
            case_id=case["case_id"],
            status=status,
            fact_reason=why,
            gap=gap,
            missing=missing or [],
            deficit=deficit,
            proof=sorted({check for item in items for check in item["witness"]}),
            edges=list(dict.fromkeys(edge["id"] for edge in edges)),
            rules=sorted(set(more).union(EDGE[e["kind"]] for e in edges)),
        )
        search(q, t, out)
        explanation = note or DETAIL[why]
        if deficit:
            explanation += f" Дефицит составляет {deficit}."
        if missing:
            explanation += " Не подтверждены " + ", ".join(missing) + "."
        if why == "EXACT" and q["coverage"] == "count":
            explanation = f"Порог {q['threshold']} достигнут по различным идентификаторам продуктов."
        if out["reason"] in ATTEMPT:
            explanation += " " + ATTEMPT[out["reason"]]
        out["rationale"] = explanation
        return out

    entity = idx["entities"].get(q["subject_id"])
    if not entity or entity["kind"] != "company" or entity["state"] != "approved":
        return result("UNRESOLVED", "IDENTITY", "IDENTITY")
    graph = defaultdict(list)
    for e in t["relations"]:
        if (
            e["kind"] in EDGE
            and e["access"] == q["access"]
            and e["at"] <= q["snapshot"]
            and e["state"] == "approved"
            and e["scope"] == case["dataset_version"]
        ):
            graph[e["src"]].append(e)
    positive = []
    negative = []
    rejected = set()
    note = None
    for row in t["assertions"]:
        b = row["body"]
        if (
            row["at"] > q["snapshot"]
            or b["access_scope"] != q["access"]
            or b["subject_id"] != q["subject_id"]
        ):
            continue
        if b["modality"] != P["default_modality"]:
            note = "Планируемое применение не подтверждает фактическую эксплуатацию."
            continue
        if b["qualifiers"]["scope"] != q["scope"]:
            note = "Свидетельство касается другого подразделения, перенос на указанную область не разрешён."
            continue
        yes = b["polarity"] == "positive"
        base = f"{b['predicate_id']}@{b['predicate_version']}"
        wanted = f"{q['predicate_id']}@{q['predicate_version']}"
        pp = path(base, wanted, graph)
        if pp is None or (pp and not yes):
            note = (
                "Продажа клиентам не подтверждает собственное использование продукта."
                if b["predicate_id"] == "sells"
                else DETAIL["NO_MATCH"]
            )
            continue
        v = b["object"]
        target = q["target"]
        op = []
        reason = "SUBPROPERTY" if pp else "EXACT"
        if target["kind"] == "quantity" and v["kind"] == "quantity":
            x, y = amount(target), amount(v)
            if x[0] != y[0]:
                rejected.add("DIMENSION")
                continue
            if x[1] != y[1]:
                continue
            if target["unit"] != v["unit"]:
                reason = "UNIT_EQ"
        elif target.get("id") == "*":
            if q["coverage"] == "known_set" and v["id"] not in q["required"]:
                continue
        elif yes:
            op = path(v["id"], target["id"], graph)
            if op is None:
                if v["kind"] == "concept_ref":
                    note = "Сведения о классе не устанавливают использование конкретного продукта."
                continue
            if op:
                reason = "CLASS"
        elif b["quantifier"] == "none":
            op = path(target["id"], v["id"], graph)
            if op is None:
                continue
            reason = "CLASS_NEGATIVE" if op else "NONE_EXACT"
        elif v != target:
            continue
        else:
            reason = "DIRECT_NEGATIVE"
        origins = {}
        for obs in t["observations"]:
            if obs["assertion"] == row["id"]:
                decision, origin = evidence(obs, row, idx, q)
                if decision == "ok" and origin:
                    origins.setdefault(origin, obs["check_id"])
                else:
                    rejected.add(decision)
        if len(origins) < q["minimum"]:
            if origins:
                rejected.add("ORIGINS")
            continue
        item = dict(
            value=v,
            why=reason,
            props=pp,
            objects=op,
            witness=list(origins.values())[: q["minimum"]],
        )
        (positive if yes else negative).append(item)

    for pos in positive:
        for neg in negative:
            inclusion = (
                []
                if pos["value"] == neg["value"]
                else path(pos["value"]["id"], neg["value"]["id"], graph)
            )
            if inclusion is None:
                continue
            conflict = (
                "PREDICATE_CONFLICT"
                if pos["props"]
                else ("CLASS_CONFLICT" if inclusion else "OPPOSED")
            )
            return result(
                "CONFLICT",
                conflict,
                "RESOLUTION",
                [pos, neg],
                [*pos["props"], *inclusion],
            )
    if positive:
        if q["coverage"] in ("count", "known_set"):
            ids = {it["value"]["id"] for it in positive}
            if q["coverage"] == "count":
                if len(ids) < q["threshold"]:
                    return result(
                        "PARTIAL",
                        "COUNT_GAP",
                        "COUNT_DEFICIT",
                        positive,
                        deficit=q["threshold"] - len(ids),
                    )
                return result("SATISFIED", "EXACT", None, positive)
            missing = sorted(set(q["required"]) - ids)
            if missing:
                return result(
                    "PARTIAL", "SET_GAP", "MISSING_MEMBERS", positive, missing=missing
                )
            return result("SATISFIED", "KNOWN_SET", None, positive)
        chosen = min(positive, key=lambda i: len(i["props"]) + len(i["objects"]))
        extra = (
            ["R5"]
            if chosen["why"] == "UNIT_EQ"
            else (["R3"] if chosen["objects"] else [])
        )
        return result(
            "SATISFIED",
            chosen["why"],
            None,
            [chosen],
            [*chosen["props"], *chosen["objects"]],
            extra,
        )
    if negative:
        chosen = negative[0]
        return result(
            "EXPLICIT_NEGATIVE", chosen["why"], None, [chosen], chosen["objects"]
        )
    for status, reason, gap in (
        ("UNRESOLVED", "UNKNOWN_TIME", "DATE"),
        ("STALE", "EXPIRED_OBSERVATION", "FRESH_EVIDENCE"),
        ("INSUFFICIENT_EVIDENCE", "ORIGINS", "INDEPENDENT_ORIGIN"),
        ("INSUFFICIENT_EVIDENCE", "BAD_LOCATOR", "VALID_EVIDENCE"),
        ("INSUFFICIENT_EVIDENCE", "TRUST", "VALID_EVIDENCE"),
        (MISSING, "DIMENSION", "FACT"),
    ):
        if reason in rejected:
            return result(status, reason, gap)
    return result(MISSING, "NO_MATCH", "FACT", note=note)


def run(partition):
    data = (BLIND / (partition + ".jsonl")).read_bytes()
    expected, n = PINS[partition]
    if sha(data) != expected:
        raise ValueError("blind input checksum")
    cases = [json.loads(line) for line in data.splitlines()]
    if len(cases) != n or len({c["case_id"] for c in cases}) != n:
        raise ValueError("missing or duplicate cases")
    rows = [assess(c) for c in cases]
    print(partition, n, Counter(r["status"] for r in rows))
    print(Counter(r["reason"] for r in rows))
    print("source", sha(Path(__file__).read_bytes()))
    if partition == "held":
        body = b"".join(canonical(row) + b"\n" for row in rows)
        with (HERE.parent / "third.jsonl").open("xb") as sink:
            sink.write(body)
        print("output", sha(body))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("partition", choices=PINS)
    run(parser.parse_args().partition)
