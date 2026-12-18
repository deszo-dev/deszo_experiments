"""Rebuild the tables only from the archived first complete CR-OPS series."""

import csv
import io
import hashlib
import json
from collections import Counter
from pathlib import Path

H = Path(__file__).resolve().parent
ROOT = H.parent
K = ROOT / "iam-v1-keycloak-close"
D = "IAM-V1-KEYCLOAK-CLOSE-R"
R = ROOT / "reports"
BASE = D[:-2]


def load(p):
    return json.loads(p.read_bytes())


def read(p):
    return p.read_text(encoding="utf8")


def write(p, s):
    p.write_text(s.strip() + "\n", encoding="utf8", newline="\n")


def sha(p):
    return hashlib.sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def path(rid, filename="cases.json"):
    return ROOT / "runs" / rid / filename


def csvrows(p):
    return list(csv.DictReader(io.StringIO(read(p))))


def table(p, rows):
    with p.open("w", encoding="utf8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def main():
    selection = load(H / "series.json")
    primary = selection["selected"]
    data = {tag: load(path(rid)) for tag, rid in primary.items()}
    c = data["MAIN"]
    times = selection["timing"]
    audit = selection["audit"]
    exchange = " ".join(k for k in c if k.startswith("exchange_"))
    reg = "server_info registration unlisted " + " ".join(
        k for k in c if k.startswith("dcr_")
    )
    matrix = "matrix_summary matrix_roles access_summary " + " ".join(
        k for k in c if k.startswith("i07_")
    )
    durations = "settings server_info session_group duration_web duration_chat duration_codex rt_chat rt_codex first_rotation_chat first_rotation_codex restart post_restart_chat post_restart_codex duration_done"
    recovery = "block_web block_chat block_codex new_after_web fresh_after_reenable new_after_codex fresh_renew_web fresh_renew_chat fresh_renew_codex after_new_consent_web after_new_consent_chat after_new_consent_codex account_block"
    evidence = {
        "V03": exchange + " " + reg + " static",
        "V04": "registration",
        "V05": "registration",
        "V07": "unlisted",
        "V09": durations,
        "V10": durations,
        "V16": recovery + " " + matrix,
        "V17": "rights_effects " + matrix,
        "V18": "rights_effects",
        "O05": exchange,
        "O02": "exchange_valid exchange_valid_again",
        "O09a": "matrix_roles unlisted",
        "O15a": "exchange_valid exchange_omitted_redirect exchange_changed_redirect exchange_valid_again",
        "O15b": "exchange_valid exchange_changed_redirect",
        "O16": "server_info session_group rt_chat rt_codex",
        "M02": "registration",
        "M03a": reg,
        "M03b": "server_info registration",
        "M10a": "server_info registration",
        "M03c": reg,
        "M10b": reg,
        "M09a": "rights_effects",
        "M09b": "rights_effects",
        "I05": recovery,
        "I07": matrix,
        "O13b": "account_block after_new_consent_chat after_new_consent_codex",
    }
    reasons = {
        "V03": "Положительные контроли BFF по обе стороны пяти отказов. S256, точный callback, state/iss, nonce, одноразовость, запрет лишних прав и проверка хранения. Анонимной записи нет, клиент вне списка получил 401 без данных. O15a выделен отдельно.",
        "V06": "При неизвестной цели код выдан, все шесть недопустимых вариантов обмена и обновления отвергнуты AS без AT/RT/ID. Положительные A и B изолированы.",
        "V07": "HTTP и локальные отрицательные проверки разделены. Реальные токены чужого issuer, неверная аудитория и истечение отклонены. Цель и отказ загрузчика также проверены на моделях. Отдельная смена ключей не участвует в зачёте.",
        "V09": times["V09"]["reason"],
        "V10": times["V10"]["reason"],
        "V16": "Блокировка действует сразу, при pending и повторном открытии. Старые цепочки закрыты после разблокировки и согласия, все три новые обновляются, сосед активен. "
        + audit["reason"],
        "V17": "Владелец читает свой объект. Чужие объекты, расширение роли и отзыв локальных прав проверены до и после обновления. В 8 отказах нет результата и исполнения. "
        + audit["reason"],
        "O05": "Два положительных контроля 200. Неверный секрет и отсутствие аутентификации дали 401/unauthorized_client, другой клиент 400/invalid_grant. В каждом отказе AT/RT/ID отсутствуют.",
        "O09a": "Отдельный субъект lab-admin читает административную информацию и не получает бизнес-доступ. У дополнительных операторов раздельные роли, прикладные machine grants выключены.",
        "I07": audit["reason"],
        "O15a": "Отсутствующий redirect_uri даёт 400/invalid_grant, точный даёт 200, изменённый 400. Совместимость с пропуском из draft-18 не подтверждена. Контракт клиентов D0 требует точный адрес.",
        "O16": "Header-only, без данных в проверенном браузерном хранилище и выборке логов. Пределы зафиксированы. Доказательства фактических сроков оцениваются по V09 и V10.",
        "M03c": "Регистрация объявлена, но анонимной фикстуре отказано политикой доверия. Инвентарь не изменился, штатный путь MCP статический.",
        "M10b": "Проверена недоступность открытой регистрации, включая отдельные параметры scope, redirect и resource. Проверка действующего DCR отложена.",
        "M03b": "CIMD выключен в serverinfo и не объявлен в discovery. Используется статический режим.",
        "M10a": "CIMD выключен. Получение произвольных документов не запускалось.",
    }
    limits = {
        "V02": "Только синтетические IdP. Не заменяет V01.",
        "V03": "O15a только совместимость. Нет гарантии для привилегированного DCR, Google или реальных агентов. См. V03.md.",
        "V04": "Модель HTTPS, фактический контракт клиента в G3.",
        "V05": "Два точных порта D0. Реальный клиент в G3.",
        "V06": "Одна цель на grant. Вторая только контроль. Функция experimental.",
        "V07": "Кеш 30 с. CR-KEYS — отдельная диагностика. Нет проверки production KMS.",
        "V08": "Одна перекрывающаяся пара и контролируемая потеря ответа, без нагрузочного вывода.",
        "V09": times["V09"]["next"],
        "V10": times["V10"]["next"],
        "V11": "Только подключения ChatGPT одного владельца в D0.",
        "V12": "Только подключения Codex одного владельца в D0.",
        "V13": "Переоткрытие локального SQLite, без распределённых отказов.",
        "V14": "Срок сопоставлен с exp и локальными решениями, часы хоста не менялись.",
        "V15": "Выход только из App. Глобальный logout не обещан.",
        "V16": audit["limit"],
        "V17": audit["limit"]
        + " Роль организации сама по себе не даёт дополнительного scope.",
        "V18": "Только фиксированный allowlist D0 и существующие объекты.",
        "V19": "Локальный MCP SDK 2.3.0, без вендорских приложений.",
        "I07": audit["limit"],
        "O15a": "В G3 проверить реальную отправку redirect_uri, пересмотреть обязательность при изменении контракта.",
        "M03c": "Нет оценки привилегированной регистрации и initial access token.",
        "M10b": "Режим для MCP не предоставлен. При включении нужны M03c и M10b целиком.",
        "M12": "Модель в CR-OPS. Реальная смена ключей проверена дополнительно в CR-KEYS.",
    }

    def build(row, key):
        k = row[key]
        prev = row["assessment"]
        status = prev
        refs = [
            x.replace("SHORT:", "MAIN:").replace("K1:", "CONFIRM:")
            for x in row["evidence_ids"].split()
            if not x.startswith("K5:")
        ]
        refs += ["MAIN:" + oid for oid in evidence.get(k, "").split()]
        refs = list(dict.fromkeys(refs))
        tags = sorted({x.split(":")[0] for x in refs})
        for ref in refs:
            tag, oid = ref.split(":")
            if oid not in data[tag]:
                raise ValueError(ref)
        ext = k in ("V01", "V20") or k.startswith("E")
        deferred = row["applicability"] == "DEFERRED" and not ext
        if k in ("V03", "O05"):
            status = "PASS"
        if k == "O15a":
            status = "COMPATIBILITY GAP"
        if k in ("V09", "V10"):
            status = times[k]["assessment"]
        if k in ("V16", "V17", "I07"):
            status = audit["assessment"]
        execution = "NOT RUN" if deferred or ext else "EXECUTED"
        basis = "Повтор в CR-OPS, критерий строки и конфигурация подтверждены напрямую."
        limit = limits.get(
            k, "Только локальные фикстуры D0, область согласно критерию строки."
        )
        if deferred:
            basis = "Режим отложен профилем 0.2.0. Наблюдения при наличии показывают только применимость."
            if not refs:
                limit = "Вне локального профиля. Вернуться при расширении режима."
        if ext:
            basis = "Требуется отдельный допуск G3."
            limit = "Реальные внешние сервисы не привлекались."
        if k in ("V09", "V10"):
            basis = "Целевой MAIN и CONFIRM. K5 и модель вынесены в TIME.md и не учитываются как целевое наблюдение."
        if k == "O15a":
            basis = "COMPATIBILITY_ONLY по таблице 0.2.0. Не учитывается как самостоятельный PASS или обязательный FAIL."
        fields = (
            [key, "title", "stage", "gates", "legacy"]
            if key == "case"
            else [
                key,
                "legacy_profiles",
                "v1",
                "classification",
                "disposition",
                "v1_condition",
            ]
        ) + ["criteria", "requirements", "oracle", "applicability"]
        return {
            **{f: row[f] for f in fields},
            "previous_execution": row["execution"],
            "previous_status": prev,
            "execution": execution,
            "assessment": status,
            "arm": "CR-OPS",
            "version": "26.8.3",
            "config": "iam-v1-keycloak-close-r/MAIN.md",
            "run_id": " ".join(primary[t] for t in tags),
            "evidence_ids": " ".join(refs),
            "basis": basis,
            "reason": reasons.get(k, row["reason"]),
            "limitations": limit,
        }

    vv = [build(row, "case") for row in csvrows(R / (BASE + ".csv"))]
    ll = [build(row, "legacy_id") for row in csvrows(K / "legacy-coverage.csv")]
    table(R / (D + ".csv"), vv)
    table(H / "legacy-coverage.csv", ll)
    ops = []
    for oid, o in c.items():
        if oid.startswith("i07_"):
            ops.append(
                dict(
                    arm="CR-OPS",
                    run_id=primary["MAIN"],
                    observation_id=oid,
                    **{
                        k: v
                        for k, v in o.items()
                        if k
                        not in {
                            "host_job",
                            "host_free_bytes",
                            "offset_ms",
                            "utc",
                            "vhdx_delta_bytes",
                        }
                    },
                    result="ALLOW" if o["expected"] == "allow" else "DENY",
                )
            )
    table(H / "I07.csv", ops)
    bound = vv[2]["legacy"].split()
    text = [
        "# V03 · полный состав проверки",
        "",
        "[Основная матрица](../reports/"
        + D
        + ".csv) · [Все исходные ID](legacy-coverage.csv). Обозначения MAIN и CONFIRM раскрыты в [выборе серий](series.json). Исполнение на одном CR-OPS.",
        "",
        "| ID | Оценка | Наблюдение и ограничение | Записи |",
        "|---|---|---|---|",
    ]
    for r in sorted(ll, key=lambda x: x["legacy_id"]):
        if r["legacy_id"] in bound:
            tail = " " + r["limitations"] if r["assessment"] != "PASS" else ""
            text.append(
                "| "
                + r["legacy_id"]
                + " | "
                + r["assessment"]
                + " | "
                + r["reason"]
                + tail
                + " | "
                + r["evidence_ids"].replace(" ", " · ")
                + " |"
            )
    text.extend(
        [
            "",
            "Для M03b/c и M10a/b проверена применимость по фактической политике. Это дополнительные контроли регистрации вне 21 прямой связи V03. Подробности приведены в [отчёте](../reports/"
            + D
            + ".md).",
        ]
    )
    write(H / "V03.md", "\n".join(text))
    gates = {"G0": "PASS"}
    for gate in ("G1", "G2-IAM", "G2-MCP", "G3"):
        results = [r["assessment"] for r in vv if gate in r["gates"].split()]
        gates[gate] = (
            "FAIL"
            if "FAIL" in results
            else "PASS"
            if results and set(results) == {"PASS"}
            else "BLOCKED"
        )
    gates.update({"G4": "NOT RUN", "IAM-03": "BLOCKED"})
    log = []
    files = set()
    for a in selection["attempts"]:
        rid = a["run_id"]
        mp = path(rid, "manifest.json")
        m = load(mp)
        files.update([mp, path(rid)])
        log.append(
            {
                **a,
                **{
                    f: m[f]
                    for f in (
                        "code_commit",
                        "block",
                        "state",
                        "arm",
                        "start",
                        "end",
                        "elapsed_s",
                        "cases_sha256",
                        "remaining",
                        "cleanup",
                    )
                },
                "host_peak_commit_bytes": m["host_job"]["peak_commit_bytes"],
            }
        )
    files.update(H.glob("*.py"))
    files.update(H.glob("*.md"))
    files.update(H.glob("*.json"))
    files.update(
        [
            H / "legacy-coverage.csv",
            H / "I07.csv",
            R / (D + ".csv"),
            R / (D + "-plan.md"),
            R / (D + ".md"),
            R / (D + "-review.md"),
        ]
    )
    for rid in (
        "iamv1qr-a-ffbc587827",
        "iamv1qr-a-63ae0eac7a",
        "iamv1kc-k5-0d9951dd41",
        "iamv1kc-short-f22ebcb27f",
    ):
        files.update([path(rid), path(rid, "manifest.json")])
    files.update([K / "time-model.json", K / "time_model.py"])
    report = dict(
        stage=D,
        profile="0.2.0",
        date="2026-12-18",
        arm="CR-OPS",
        version="26.8.3",
        assessment="BLOCKED",
        recommendation="Do not advance to IAM-03",
        production_approved=False,
        external_execution="NOT RUN",
        historical_decisions_changed=False,
        inputs="iam-v1-keycloak-close-r/SCOPE.json",
        selected=primary,
        attempts=log,
        timing=times,
        audit=audit,
        independent_replay="separate review agent on same host",
        experimental_feature="resource-indicators",
        gates=gates,
        counts={
            "local": dict(
                Counter(r["assessment"] for r in vv if r["stage"] != "EXTERNAL")
            ),
            "external_not_run": sum(r["execution"] == "NOT RUN" for r in vv),
            "legacy": dict(Counter(r["assessment"] for r in ll)),
        },
        open_local=[
            r["case"]
            for r in vv
            if r["assessment"] != "PASS" and r["stage"] != "EXTERNAL"
        ],
        cases=vv,
        legacy="iam-v1-keycloak-close-r/legacy-coverage.csv",
        artifacts_sha256_lf={
            f.relative_to(ROOT).as_posix(): sha(f) for f in sorted(files)
        },
    )
    write(R / (D + ".json"), json.dumps(report, ensure_ascii=False, indent=2))
    print(report["counts"], gates)


if __name__ == "__main__":
    main()
