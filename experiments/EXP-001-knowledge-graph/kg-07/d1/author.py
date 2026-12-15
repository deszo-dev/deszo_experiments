"""Producer pass, based on the authored situation. This is not blind review."""

from corpus import ATTEMPTS, HERE, immutable, jsonl, records, require

RATIONALE = {
    "direct": "Прямое наблюдение того же продукта в запрошенной области.",
    "alias": "Иноязычное название закреплено за тем же ID продукта.",
    "independent": "Прямые подтверждения опираются на два разных первоисточника.",
    "count": "Два допустимых различных объекта достигают порога.",
    "known_set": "Для каждой позиции перечня есть прямое свидетельство.",
    "unit": "Мощность в кВт совпадает после перевода в МВт.",
    "member": "Используемый экземпляр входит в запрошенный класс.",
    "ancestor": "Экземпляр входит в подкласс запрошенного класса.",
    "subclass": "Существование в подклассе влечёт существование в родительском классе.",
    "r4": "Владение с фактическим применением включает применение по R4.",
    "class_negative": "Отрицание для всего класса распространяется на конкретный экземпляр.",
    "negative": "Прямо засвидетельствовано отсутствие использования этого продукта.",
    "stale": "С июня прошло более 90 дней. Поздняя загрузка не обновляет дату наблюдения.",
    "conflict": "Допустимые свидетельства противоположны для того же состояния.",
    "class_conflict": "Наличие экземпляра противоречит отрицанию всего родительского класса.",
    "unknown_date": "Дата наблюдения не определена, поэтому свежесть не установлена.",
    "scope": "Свидетельство относится к отделу закупок, а нужен другой участок.",
    "partial_count": "Установлено два разных продукта из требуемых трёх.",
    "partial_set": "Подтверждены первые две позиции. Третья остаётся неизвестной.",
    "missing": "Засвидетельствован другой продукт из того же класса.",
    "reverse": "Класс известен без идентификации запрошенного продукта.",
    "plan": "План применения не подтверждает текущее использование.",
    "sales": "Продажи клиентам не свидетельствуют о собственном применении.",
    "ambiguous": "Название соответствует двум юридическим лицам. Нужна идентификация.",
    "dimension": "Мощность и энергия имеют разные размерности.",
    "copies": "Обе публикации ссылаются на один первоисточник. Нужны два.",
    "untrusted": "Источник не прошёл квалификацию прямого доказательства.",
    "private_fact": "Утверждение недоступно данному читателю.",
    "private_source": "У публичного утверждения нет доступного подтверждения.",
    "hold": "Пустая проверка A с тем же запросом и версией ещё применима.",
    "hold_send": "Прежняя проверка применима только к A. Для B нужен поиск.",
    "expired": "Прошло ровно семь дней, поэтому повтор обязателен.",
    "backoff": "Ошибка произошла менее часа назад. Повтор временно отложен.",
    "changed": "Версия источника изменилась, проверку нужно повторить.",
    "canceled": "Прерванный поиск не подтверждает завершение области.",
    "retry": "После сбоя прошёл час. Можно повторить попытку.",
    "mismatch": "Требование к независимым источникам изменилось.",
    "private_attempt": "Запись попытки недоступна для повторного использования.",
    "unknown": "Неизвестная текущая версия требует нового поиска.",
    "budget": "Потребность остаётся при исчерпанном бюджете.",
    "query_changed": "Формулировка веб-запроса отличается.",
}

DECISIONS = {
    "direct": ("SATISFIED", "EXACT", None),
    "known_set": ("SATISFIED", "KNOWN_SET", None),
    "unit": ("SATISFIED", "UNIT_EQ", None),
    "member": ("SATISFIED", "CLASS", None),
    "r4": ("SATISFIED", "SUBPROPERTY", None),
    "class_negative": ("EXPLICIT_NEGATIVE", "CLASS_NEGATIVE", None),
    "negative": ("EXPLICIT_NEGATIVE", "DIRECT_NEGATIVE", None),
    "stale": ("STALE", "EXPIRED_OBSERVATION", "FRESH_EVIDENCE"),
    "conflict": ("CONFLICT", "OPPOSED", "RESOLUTION"),
    "class_conflict": ("CONFLICT", "CLASS_CONFLICT", "RESOLUTION"),
    "unknown_date": ("UNRESOLVED", "UNKNOWN_TIME", "DATE"),
    "ambiguous": ("UNRESOLVED", "IDENTITY", "IDENTITY"),
    "partial_count": ("PARTIAL", "COUNT_GAP", "COUNT_DEFICIT"),
    "partial_set": ("PARTIAL", "SET_GAP", "MISSING_MEMBERS"),
    "dimension": ("MISSING", "DIMENSION", "FACT"),
    "copies": ("INSUFFICIENT_EVIDENCE", "ORIGINS", "INDEPENDENT_ORIGIN"),
    "untrusted": ("INSUFFICIENT_EVIDENCE", "TRUST", "VALID_EVIDENCE"),
    "missing": ("MISSING", "NO_MATCH", "FACT"),
}
for group, types in {
    "direct": ["alias", "independent", "count"],
    "member": ["ancestor", "subclass"],
    "missing": [
        "scope",
        "reverse",
        "plan",
        "sales",
        "private_fact",
        "private_source",
        "hold",
        "hold_send",
        *ATTEMPTS,
    ],
}.items():
    DECISIONS.update(dict.fromkeys(types, DECISIONS[group]))
require(DECISIONS.keys() == RATIONALE.keys(), "scenario annotations")

ATTEMPT_REASON = {
    "hold": "REUSE_ATTEMPT",
    "hold_send": "REUSE_ATTEMPT",
    "expired": "TTL_EXPIRED",
    "backoff": "BACKOFF",
    "changed": "VERSION_CHANGED",
    "canceled": "INCOMPLETE_ATTEMPT",
    "retry": "RETRY",
    "mismatch": "ATTEMPT_MISMATCH",
    "unknown": "VERSION_UNKNOWN",
    "budget": "BUDGET",
    "query_changed": "QUERY_MISMATCH",
}


def label(case, kind, branch):
    query, tables = case["query"], case["tables"]
    status, fact_reason, gap = DECISIONS[kind]
    member, parent = branch + "-1", branch + "-parent"
    edges, rules = {
        "member": ([member], ["R2", "R3"]),
        "ancestor": ([member, parent], ["R1", "R2", "R3"]),
        "subclass": ([parent], ["R1", "R3"]),
        "class_negative": ([member, parent], ["R1", "R2"]),
        "class_conflict": ([member, parent], ["R1", "R2"]),
        "unit": ([], ["R5"]),
        "r4": (["own-use"], ["R4"]),
    }.get(kind, ([], []))
    proof = []
    if not gap or status in {"PARTIAL", "CONFLICT"}:
        proof = sorted(obs["check_id"] for obs in tables["observations"])
    action = {
        "ambiguous": "DEFER_LOCAL",
        "backoff": "DEFER_RETRY",
        "budget": "DEFER_BUDGET",
        "hold": "HOLD",
        "hold_send": "HOLD",
    }.get(kind, "SEND")
    reason = ATTEMPT_REASON.get(kind, fact_reason)
    dispatch = "NONE"
    parts = []
    if gap:
        attempt = None
        if tables["attempts"] and kind != "private_attempt":
            attempt = tables["attempts"][0]["id"]
        parts.append(dict(part="A", action=action, reason=reason, attempt=attempt))
        dispatch = action if action.startswith("DEFER_") else action + "_A"
        if kind == "hold_send":
            parts.append(dict(part="B", action="SEND", reason="NO_MATCH", attempt=None))
            dispatch, reason = "SEND_B", "REUSE_A_ONLY"
    return dict(
        case_id=case["case_id"],
        status=status,
        fact_reason=fact_reason,
        gap=gap,
        missing=query["required"][2:] if kind == "partial_set" else [],
        deficit=int(kind == "partial_count"),
        proof=proof,
        edges=edges,
        rules=rules,
        need_search=bool(gap),
        dispatch=dispatch,
        reason=reason,
        parts=parts,
        rationale=RATIONALE[kind],
    )


def prepare():
    for split, name in (("calibration", "calibration"), ("held", "producer")):
        rows = [label(row, kind, branch) for row, kind, branch, _ in records(split)]
        rows.sort(key=lambda r: r["case_id"])
        immutable(HERE / "reviews" / f"{name}.jsonl", jsonl(rows))


if __name__ == "__main__":
    prepare()
