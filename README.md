# DESZO Experiments

Репозиторий независимых архитектурных и технических экспериментов DESZO. Эксперименты проверяют гипотезы до принятия production-решений; отрицательные и неполные результаты сохраняются наряду с положительными.

## Реестр

| ID | Эксперимент | Статус |
|---|---|---|
| EXP-001 | [Knowledge Graph for Company Facts](experiments/EXP-001-knowledge-graph/README.md) — формализация и переиспользование фактов, сравнение SQL, property graph и RDF | KG-00–03 приняты по ревью в пределах стенда. [KG-05R](experiments/EXP-001-knowledge-graph/reports/KG-05R.md): оптимизация PostgreSQL. [KG-06](experiments/EXP-001-knowledge-graph/reports/KG-06.md): 23,08% экономии отправок на синтетическом D3 против точного кеша. [KG-07](experiments/EXP-001-knowledge-graph/reports/KG-07.md) и [итог EXP-001](experiments/EXP-001-knowledge-graph/REPORT.md) — Partial Go для исследований. Экономия отправок 22,43% на контроле и 0% в пилоте из 20 компаний |
| EXP-002 | [OAuth 2.1 & IAM: готовые решения](experiments/EXP-002-oauth-iam/README.md) — сравнение готовых Authorization Server / IdP для MCP, ChatGPT, Codex и общей IAM | [IAM-DECISION](experiments/EXP-002-oauth-iam/reports/IAM-DECISION.md) · [IAM-SEC-FINAL, NO GO](experiments/EXP-002-oauth-iam/reports/IAM-SEC-FINAL.md) · [IAM-02S](experiments/EXP-002-oauth-iam/reports/IAM-02S.md) · [IAM-02R](experiments/EXP-002-oauth-iam/reports/IAM-02R.md) · [План IAM-03](experiments/EXP-002-oauth-iam/reports/IAM-03-plan.md) · [IAM-01R](experiments/EXP-002-oauth-iam/reports/IAM-01R.md) · [IAM-02](experiments/EXP-002-oauth-iam/reports/IAM-02.md). [IAM-KEYCLOAK-FINAL](experiments/EXP-002-oauth-iam/reports/IAM-KEYCLOAK-FINAL.md) — Keycloak 26.8.2 NO GO на [K0](experiments/EXP-002-oauth-iam/iam-keycloak-final/SCREENING.md) для обеих конфигураций, REVIEW PENDING. [DESZO IAM v1 / 0.2.0](experiments/EXP-002-oauth-iam/iam-v1/PROFILE.md) утверждён. [IAM-V1-QUALIFICATION](experiments/EXP-002-oauth-iam/reports/IAM-V1-QUALIFICATION.md) — stable NO GO, экспериментальный online BLOCKED / REVIEW PENDING. [IAM-V1-RESCREEN](experiments/EXP-002-oauth-iam/reports/IAM-V1-RESCREEN-plan.md) — PLANNED / NOT RUN, [стратегия сравнения 11 кандидатов](experiments/EXP-002-oauth-iam/iam-v1-rescreen/SELECTION.md) по неизменному 0.2.0. G1/G2 открыты, IAM-03 BLOCKED. [Протокол 0.1.0](experiments/EXP-002-oauth-iam/PROTOCOL.md). Собственная реализация AS исключена |
| EXP-003 | [Fact Extraction & Verification](experiments/EXP-003-web-knowledge-acquisition/README.md) — извлечение и проверка утверждений по предоставленным документам | [WKA-01 · задание](experiments/EXP-003-web-knowledge-acquisition/reports/WKA-01-plan.md) подготовлено. [WKA-00](experiments/EXP-003-web-knowledge-acquisition/reports/WKA-00.md) и [WKA-00B](experiments/EXP-003-web-knowledge-acquisition/reports/WKA-00B.md) завершены, REVIEW PENDING |
| EXP-004 | [Web Data Acquisition](experiments/EXP-004-web-data-acquisition/README.md) — выбор готовых инструментов сбора и подготовки документов под управлением Codex | [WDA-00 · задание](experiments/EXP-004-web-data-acquisition/reports/WDA-00-plan.md) подготовлено. Измерения не начаты |

EXP-003 и EXP-004 можно вести параллельно. [Формат передачи документов](experiments/EXP-004-web-data-acquisition/DOCUMENT_HANDOFF.md) позволяет проверять извлечение на сохранённых материалах и независимо сравнивать способы их получения.

## Предлагаемая организация

Каждый эксперимент располагается в `experiments/EXP-NNN-short-name/`. README описывает задачу, гипотезы, границы и ожидаемые результаты; PROTOCOL.md фиксирует критерии корректности, методику и условия принятия решения. По мере реализации добавляются воспроизводимый код, fixtures, конфигурации, отчёты этапов и итоговый REPORT.md. Статусы обновляются только по фактически выполненной работе.

Не коммитить секреты, пользовательские данные, тяжёлые выгрузки, Docker volumes, необязательные build artifacts и материалы без права распространения. Фиксировать версии, хеши входных данных, команды и результаты; отличать гипотезы от измерений. Изменение замороженного протокола требует новой редакции и повторения затронутых проверок. Эксперимент сам по себе не является решением об интеграции в production.

Задачи и результаты ведутся внутри репозитория; GitHub Issues не обязательны.
