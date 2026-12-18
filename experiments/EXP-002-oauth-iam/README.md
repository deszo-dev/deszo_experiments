# EXP-002 — OAuth 2.1 & IAM: готовые решения

**Статус** — [DESZO IAM v1 / 0.2.0](iam-v1/PROFILE.md) утверждён и не изменён. [IAM-V1-RESCREEN](reports/IAM-V1-RESCREEN.md) завершён документально по 11 продуктам и 16 конфигурациям, исторический REVIEW PENDING сохранён. [IAM-V1-QUALIFICATION-R](reports/IAM-V1-QUALIFICATION-R.md) — исследование принято с замечаниями. Keycloak Community 26.8.3 online BLOCKED (7 V PASS на том этапе), AuthPlane OSS 0.2.5 + Keycloak stable BLOCKED по связи аккаунтов, Rauthy OSS 0.38.4 NO GO по C0/O10a без запуска. FusionAuth Essentials — коммерческий резерв. Keycloak 26.8.2 online q5 остаётся BLOCKED / REVIEW PENDING. [IAM-V1-KEYCLOAK-CLOSE](reports/IAM-V1-KEYCLOAK-CLOSE.md) — Keycloak 26.8.3 online, 13 из 18 локальных PASS, 5 BLOCKED, 2 внешних NOT RUN. G1/G2, G3 и IAM-03 BLOCKED, G4 NOT RUN. REVIEW PENDING. [IAM-V1-KEYCLOAK-CLOSE-R](reports/IAM-V1-KEYCLOAK-CLOSE-R.md) — CR-OPS, 16 из 18 локальных PASS. V09 и V10 BLOCKED, V01 и V20 NOT RUN. Переход к IAM-03 заблокирован. Исторические [Logto NO GO](reports/IAM-SEC-FINAL.md) и [Keycloak NO GO 0.1.6](reports/IAM-KEYCLOAK-FINAL.md) сохранены.

**Редакция протокола:** 0.1.0 (исторический; неизменён)  
**Действующий продуктовый профиль:** [0.2.0](iam-v1/PROFILE.md) — утверждён 2026-12-15  
**Дата:** 2026-12-14  
**Тип:** независимый сравнительный архитектурный эксперимент  
**Протокол:** [PROTOCOL.md](PROTOCOL.md)

## Цель

Выбрать не язык реализации Authorization Server, а готовый продукт или поддерживаемый состав готовых компонентов, пригодный для нескольких приложений DESZO. Проверить совместимость с защищённым HTTP MCP (research_exec в качестве первого прикладного сценария), ChatGPT и Codex; вход в приложения DESZO через Google; федерацию идентичности, управление сессиями, токенами и клиентами; безопасность и стоимость эксплуатации.

Собственная реализация OAuth/OIDC Authorization Server исключена. Не форкать продукты и не компенсировать отсутствующие протокольные функции собственным сервером выдачи токенов. Небольшой экспериментальный resource server, тестовые клиенты, конфигурации и интеграционный код допустимы на последующих этапах: это проверка готового IAM, а не разработка нового IAM.

## Гипотезы

- H1: хотя бы одно готовое решение удовлетворит современному OAuth-профилю и реальному MCP без изменения ядра.
- H2: единая система идентичности пригодна для первого и стороннего клиента без привязки внутреннего user_id к email или конкретному провайдеру.
- H3: полная стоимость self-hosted IAM определяется всем требуемым стеком, а не только памятью процесса Authorization Server.
- H4: безопасность, жизненный цикл и переносимость могут изменить выбор даже при одинаковом успешном OAuth-flow.
- H5: заявленная поддержка OAuth 2.1 и MCP не обязательно означает поддержку нужных клиентских режимов, RFC 8707 или готовность к production.

## План

| Этап | Задача | Статус |
|---|---|---|
| IAM-00 | Обзор готовых продуктов, нормативная матрица, фиксация версий, критериев и бюджета | [Скрининг](reports/IAM-00.md) и [условный допуск P0/P1](reports/IAM-00-review.md) |
| IAM-01 | Локальная проверка OAuth/OIDC и security cases | [EXPLORATORY](reports/IAM-01.md) · [Результаты по сценариям](reports/IAM-01-reserve.csv) · [Исходная пятёрка](reports/IAM-01-reviewed.csv) |
| IAM-01R | Проверка замечаний R01–R06 и единый профиль трёх кандидатов | [Разбор](reports/IAM-01R.md) · [Исходная разметка](reports/IAM-01R-baseline.csv) · [Повтор](reports/IAM-01R.csv) |
| IAM-02 | HTTP MCP с двумя ресурсами и тремя режимами регистрации | [EXPLORATORY](reports/IAM-02.md) · [Матрица P2](reports/IAM-02.csv) · [Запуски](reports/IAM-02-runs.json) |
| IAM-02R | Сторонний клиент и CIMD в Logto, аудитории Rauthy, отдельный профиль Keycloak и валидация токенов | [Отчёт](reports/IAM-02R.md) · [Матрица](reports/IAM-02R.csv) · [Запуски](reports/IAM-02R-runs.json) · [Воспроизведение](iam-02r/README.md) |
| IAM-02S | Безопасность Logto, раздельный отзыв клиентов и официальный MCP SDK | [Отчёт](reports/IAM-02S.md) · [Матрица](reports/IAM-02S.csv) · [Запуски](reports/IAM-02S-runs.json) · [Воспроизведение](iam-02s/README.md) · [Макет IAM-03](iam-02s/external/README.md) · G1 и G2 открыты |
| IAM-DECISION | Политика делегирования, отзыв, абсолютные сроки и границы ответственности | [Решение для D0](reports/IAM-DECISION.md) · [Профиль 0.1.5](iam-sec-final/profile.json) |
| IAM-SEC-FINAL | Проверка экземпляров grant, повторного входа и отзыва. Переоценка IAM-02S | [NO GO](reports/IAM-SEC-FINAL.md) · [Матрица](reports/IAM-SEC-FINAL.csv) · [Сводка](reports/IAM-SEC-FINAL.json) · [Воспроизведение](iam-sec-final/README.md) |
| IAM-KEYCLOAK-FINAL | Проверка готового Keycloak 26.8.2 по строгому профилю DESZO | [Задание](reports/IAM-KEYCLOAK-FINAL-plan.md) · [NO GO на K0](reports/IAM-KEYCLOAK-FINAL.md) · [Матрица](reports/IAM-KEYCLOAK-FINAL.csv) · [Воспроизведение](iam-keycloak-final/README.md). K1–K5 NOT RUN. IAM-03 BLOCKED |
| DESZO IAM v1 | Утверждённый продуктовый профиль 0.2.0 | [Требования](iam-v1/PROFILE.md) · [JSON](iam-v1/profile.json) · [20 сценариев / legacy mapping](iam-v1/CASES.json) · OWNER APPROVED, квалификация BLOCKED |
| IAM-V1-QUALIFICATION | Переоценка исторических доказательств, целевые проверки Keycloak и read-only MCP | [Задание](reports/IAM-V1-QUALIFICATION-plan.md) · [Отчёт](reports/IAM-V1-QUALIFICATION.md) · [Матрица](reports/IAM-V1-QUALIFICATION.csv) · [JSON](reports/IAM-V1-QUALIFICATION.json) · [Воспроизведение](iam-v1-qualification/README.md) · [REVIEW PENDING](reports/IAM-V1-QUALIFICATION-review.md). Stable NO GO, экспериментальный online BLOCKED |
| IAM-V1-RESCREEN | Документальная переоценка 11 продуктов, 16 конфигураций по 0.2.0 | [Стратегия](iam-v1-rescreen/SELECTION.md) · [Критерии](iam-v1-rescreen/CANDIDATES.json) · [Задание](reports/IAM-V1-RESCREEN-plan.md) · [Отчёт](reports/IAM-V1-RESCREEN.md) · [JSON](reports/IAM-V1-RESCREEN.json) · [Конфигурации](iam-v1-rescreen/ARMS.json) · [Матрица](iam-v1-rescreen/SCREENING.csv) · [Источники](iam-v1-rescreen/SOURCES.json) · REVIEW PENDING |
| IAM-V1-QUALIFICATION-R | Пять локальных серий A/B. Rauthy остановлен до Docker. G3 BLOCKED, G4 NOT RUN | [Задание](reports/IAM-V1-QUALIFICATION-R-plan.md) · [Scope](iam-v1-qualification-r/SCOPE.json) · [Отчёт](reports/IAM-V1-QUALIFICATION-R.md) · [JSON](reports/IAM-V1-QUALIFICATION-R.json) · [60 V](reports/IAM-V1-QUALIFICATION-R.csv) · [189 legacy](iam-v1-qualification-r/legacy-coverage.csv) · [18 шагов](iam-v1-qualification-r/targeted.csv) · [Воспроизведение](iam-v1-qualification-r/README.md) · [Исторический draft](reports/IAM-V1-QUALIFICATION-R-draft.md) · [REVIEW PENDING](reports/IAM-V1-QUALIFICATION-R-review.md) |
| IAM-V1-KEYCLOAK-CLOSE | Keycloak 26.8.3 online. 13 локальных PASS, допуск BLOCKED | [План](iam-v1-keycloak-close/PLAN.md) · [Отчёт](reports/IAM-V1-KEYCLOAK-CLOSE.md) · [JSON](reports/IAM-V1-KEYCLOAK-CLOSE.json) · [20 V](reports/IAM-V1-KEYCLOAK-CLOSE.csv) · [63 legacy](iam-v1-keycloak-close/legacy-coverage.csv) · [Сроки](iam-v1-keycloak-close/TIME.md) · [Воспроизведение](iam-v1-keycloak-close/README.md) |
| IAM-V1-KEYCLOAK-CLOSE-R | Keycloak 26.8.3 CR-OPS, 16 локальных PASS. V09 и V10 BLOCKED | [Задание](reports/IAM-V1-KEYCLOAK-CLOSE-R-plan.md) · [Отчёт](reports/IAM-V1-KEYCLOAK-CLOSE-R.md) · [20 V](reports/IAM-V1-KEYCLOAK-CLOSE-R.csv) · [JSON](reports/IAM-V1-KEYCLOAK-CLOSE-R.json) · [K1–K6](reports/IAM-V1-KEYCLOAK-CLOSE-R-review.md) · [Проверка](iam-v1-keycloak-close-r/README.md) |
| IAM-03 | Реальный ChatGPT / Codex / Google, только read-only по 0.2.0 после допуска | BLOCKED · V01/V20 NOT RUN · [новые условия](reports/IAM-V1-QUALIFICATION-plan.md#7-переход-к-iam-03-v1-только-предложение-не-запуск) · [исторический план 0.1.x](reports/IAM-03-plan.md) |
| IAM-04 | Нагрузка, отказоустойчивость, backup/restore, обновления | NOT RUN |
| IAM-05 | Сравнение стоимости, рисков и независимое итоговое ревью | NOT RUN |

Сохранены [исходный профиль](iam-00/PROFILE.md), [уточнения IAM-01](iam-01/profile.json), [закреплённые образы](iam-01/images.json) и [инструкция по повторению](harness/README.md). [Профиль 0.1.2](iam-01r/profile.json) и [воспроизведение IAM-01R и IAM-02](iam-02/README.md) описывают локальную проверку с синтетическими объектами. Реальные Google, ChatGPT, Codex и research_exec в ней не участвовали. Допуска к production нет.
