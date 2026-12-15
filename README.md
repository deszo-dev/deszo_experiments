# DESZO Experiments

Репозиторий независимых архитектурных и технических экспериментов DESZO. Эксперименты проверяют гипотезы до принятия production-решений; отрицательные и неполные результаты сохраняются наряду с положительными.

## Реестр

| ID | Эксперимент | Статус |
|---|---|---|
| EXP-001 | [Knowledge Graph for Company Facts](experiments/EXP-001-knowledge-graph/README.md) — формализация и переиспользование фактов, сравнение SQL, property graph и RDF | [KG-00](experiments/EXP-001-knowledge-graph/reports/KG-00.md) закрыт. [KG-01](experiments/EXP-001-knowledge-graph/reports/KG-01.md) и [KG-02](experiments/EXP-001-knowledge-graph/reports/KG-02.md) приняты по ревью исправлений. В [KG-03](experiments/EXP-001-knowledge-graph/reports/KG-03.md) AGE и Neo4j повторили все 167 ответов PostgreSQL до и после перезапуска. Независимый запуск и нагрузочные испытания ожидаются |
| EXP-002 | [OAuth 2.1 & IAM: готовые решения](experiments/EXP-002-oauth-iam/README.md) — сравнение готовых Authorization Server / IdP для MCP, ChatGPT, Codex и общей IAM | [IAM-DECISION](experiments/EXP-002-oauth-iam/reports/IAM-DECISION.md) · [IAM-SEC-FINAL, NO GO](experiments/EXP-002-oauth-iam/reports/IAM-SEC-FINAL.md) · [IAM-02S](experiments/EXP-002-oauth-iam/reports/IAM-02S.md) · [IAM-02R](experiments/EXP-002-oauth-iam/reports/IAM-02R.md) · [План IAM-03](experiments/EXP-002-oauth-iam/reports/IAM-03-plan.md) · [IAM-01R](experiments/EXP-002-oauth-iam/reports/IAM-01R.md) · [IAM-02](experiments/EXP-002-oauth-iam/reports/IAM-02.md). G1 и G2 открыты. [Протокол 0.1.0](experiments/EXP-002-oauth-iam/PROTOCOL.md). Собственная реализация AS исключена |

## Предлагаемая организация

Каждый эксперимент располагается в `experiments/EXP-NNN-short-name/`. README описывает задачу, гипотезы, границы и ожидаемые результаты; PROTOCOL.md фиксирует критерии корректности, методику и условия принятия решения. По мере реализации добавляются воспроизводимый код, fixtures, конфигурации, отчёты этапов и итоговый REPORT.md. Статусы обновляются только по фактически выполненной работе.

Не коммитить секреты, пользовательские данные, тяжёлые выгрузки, Docker volumes, необязательные build artifacts и материалы без права распространения. Фиксировать версии, хеши входных данных, команды и результаты; отличать гипотезы от измерений. Изменение замороженного протокола требует новой редакции и повторения затронутых проверок. Эксперимент сам по себе не является решением об интеграции в production.

Задачи и результаты ведутся внутри репозитория; GitHub Issues не обязательны.
