# IAM-V1-RESCREEN — повторная оценка готовых IAM по DESZO v1

**Статус:** PLANNED / NOT RUN  
**Дата:** 2026-12-16  
**Эксперимент:** [EXP-002](../README.md)  
**Вход:** [DESZO IAM v1 / 0.2.0](../iam-v1/PROFILE.md), [стратегия отбора](../iam-v1-rescreen/SELECTION.md), [реестр 11 кандидатов / критерии S01–S09](../iam-v1-rescreen/CANDIDATES.json).  
**База:** [0a2dcc0](https://github.com/deszo-dev/deszo_experiments/commit/0a2dcc0a6eeaa9dcf5b7f0fba524a8c63fd83785).  
**Мандат:** документальная переоценка, без Docker, без внешних интеграций. Публикация задания не запускает работу.

## 0. Цель

Возобновить сравнение перспективных готовых IAM после утверждения профиля 0.2.0. Не считать Keycloak выбранным победителем лишь потому, что он получил наиболее подробное исследование. Выяснить, какие предыдущие ограничения больше не применяются, какие остаются, какие кандидаты/версии/редакции действительно подходят к целевому локальному сравнительному этапу. Получить обоснованный shortlist, а не новые универсальные требования.

**Scope:** 11 кандидатов A1–A11 из [IAM-00](IAM-00.md) и [исходного реестра](../iam-00/CANDIDATES.json). Разрешено проверять новые официальные релизы и поддерживаемые редакции каждого из этих продуктов. Не расширять список автоматически. Не создавать production Accounts/Gateway, собственный AS, форк, патч, протокольный прокси, token rewriting, самописную выдачу. Не покупать продукт, не разворачивать стек, не использовать реальные аккаунты, Google, ChatGPT, Codex, публичный хост или реальные данные. Только чтение официальных публичных источников, исходников и архивов репозитория.

## 1. Замороженные входы

| Вход | Назначение |
|---|---|
| [PROFILE.md](../iam-v1/PROFILE.md) / [profile.json](../iam-v1/profile.json) | Утверждённые IAM-01–12, policy 0.2.0 |
| [CASES.json](../iam-v1/CASES.json) | 20 V, 63 legacy mappings; все обязательные subcases |
| [PROTOCOL.md](../PROTOCOL.md), [D0](../iam-00/D0.json), [old CASES](../iam-00/CASES.json) | Метод, бюджет, исторические security oracle |
| [IAM-00](IAM-00.md), [CANDIDATES](../iam-00/CANDIDATES.json) | Исторические 11 кандидатов, версии и основания |
| [IAM-01](IAM-01.md), [IAM-01R](IAM-01R.md), [IAM-02](IAM-02.md), [IAM-02R](IAM-02R.md), [IAM-02S](IAM-02S.md) | Исходные PASS/FAIL/BLOCKED, наблюдения по AS/client/RS |
| [IAM-SEC-FINAL](IAM-SEC-FINAL.md), [IAM-KEYCLOAK-FINAL](IAM-KEYCLOAK-FINAL.md) | Исторические NO GO по 0.1.x |
| [IAM-V1-QUALIFICATION](IAM-V1-QUALIFICATION.md), [selected evidence](../runs/iamv1q-resource-8dadd5d3e9/cases.json), [review pending](IAM-V1-QUALIFICATION-review.md) | Точная online q5: 4 V PASS, 16 BLOCKED; stable NO GO, offline q3 NO GO |
| [SELECTION.md](../iam-v1-rescreen/SELECTION.md), [CANDIDATES.json](../iam-v1-rescreen/CANDIDATES.json) | Процедурная смена стратегии и индивидуальные вопросы |

Не менять эти файлы, старые verdict, манифесты, hash locks, результаты или прежний план. Сохранить точные Git blob/commit идентификаторы входов и ссылки на первичные наблюдения. В карте V/legacy использовать объединение явно существующих прямых и обратных связей (в частности M04a/V07), отметить известную асимметрию; не редактировать frozen CASES. Будущий план IAM-V1-QUALIFICATION-R создаётся отдельно.

## 2. RS0 — восстановление причин отбора

Для каждого A1–A11 прочитать историческое решение и конкретные evidence (включая старые конфигурации, причины остановки и непройденные подусловия). В отдельной таблице сохранить:

- historical version/edition/arm, old profile, case/R ID, raw verdict, evidence/ref;
- classification: NORMATIVE/SECURITY, INTEROP, PRODUCT_POLICY, CONFIG, HARNESS, MATURITY, LICENSE/EDITION, UNKNOWN;
- v1 applicability: RETAINED / CHANGED / DEFERRED / NOT APPLICABLE (reviewed rationale);
- что именно нужно подтвердить заново и возможен ли supported fix/config.

Не считать отмену требований A+B/per-grant, 24h абсолютного срока или обязательности конкретного метода регистрации отменой строгой ротации, resource confinement, identity security, безопасного callback, запрета расширения scopes и отзыва. Отдельно сохранить historical Rauthy O10a, Casdoor I02/O02/O15b, Authorizer O02/O10a/O13/O14, Logto O11. Negative HTTP 200 сам по себе не доказывает выдачу пригодного токена; отсутствие независимого доказательства не закрывает blocker. Не переносить verdict разных версий или arms.

## 3. RS1 — версии, поставка и первичные источники

Для каждого продукта проверить **фактические** latest supported stable release(s) на дату исследования и историческую версию как baseline. Не использовать строку версии из CANDIDATES.json как актуальный факт. Если release channel pre-1.0, preview, enterprise-only или не поддерживается — отметить. Сопоставить release date, tag/commit, официальную документацию конкретной версии, security advisories и исправления известных блокеров, лицензию, edition/entitlements и поддерживаемый способ self-host. Отдельно OSS/free/community и коммерческий режим; не покупать и не делать вывод по cloud guide о бесплатной поставке.

Проверить доступность готовых OCI образов/поддерживаемых пакетов, manifest index и platform digest там, где доступно без развёртывания, обязательные зависимости, готовую login/consent/federation интеграцию. Для закрытого продукта использовать доступные официальные источники и явно ограничить глубину подтверждения. Не требовать полного source audit как нового продуктового требования. Не выдумывать digest, хеш, дату, feature, license, CVE или отсутствие уязвимостей. Фиксировать недоступное и влияние на G0. Не скачивать/запускать контейнеры только ради screening.

Перечитать применимые версии OAuth/OIDC/RFC 9700, 7636, 8252, 8707, 9207, 9728, 7009, 8725, MCP и официальные контракты [OpenAI auth](https://developers.openai.com/plugins/build/auth), [Codex MCP](https://developers.openai.com/codex/mcp/). Использовать ранее зафиксированные документы как историческую основу, проверить актуальность перед freeze. Не ослаблять 0.2.0 ради нового поставщика и не добавлять требования latest draft, не нужные обязательному профилю/клиентам. Любое реальное противоречие текущему нормативному контракту оформить для решения владельца, а не незаметно менять oracle. При фактическом отсутствии static mode у клиента — BLOCKED, не автоматически выбирать DCR/CIMD.

## 4. RS2 — одинаковый screening для всех

Для каждой **точной candidate arm** выполнить S01–S09 из [реестра](../iam-v1-rescreen/CANDIDATES.json), сопоставив все 12 IAM-требований, 20 V и применимые 63 legacy. Критерии S — группировка существующего oracle, а не новые requirements.

| Приоритет | Проверка | Что требуется на документальном этапе |
|---|---|---|
| P0 | S04 / V08 | Strict zero reuse, terminal family handling, concurrency/recovery; источник supported mode и доказательства/неизвестность |
| P0 | S05 / V06/V07 | Server-side resource binding на authorize/exchange/renew, unknown/out-of-grant confinement, target aud, token purpose and other RS isolation |
| P0 | S02 / V02 | Stable identity, Google capability, no silent email merge, linking/disable |
| P0 | S07 / V11–V16 | Revoke всей группы user/client, старые цепочки не оживают, peer and other user retained, local pending/block |
| P1 | S06 / V09/V10/V14/V15 | RT idle 7d, AT 300s, long-lived with documented maximum, ordinary App logout independent |
| P1 | S03 / V03/V04/V05/V19/V20 | Static clients, exact actual callback, PKCE, metadata/issuer, public/confidential auth; SDK path |
| P1 | S08 / V17/V18 | Минимальный поддерживаемый контракт для read-only DESZO; не требовать IAM object/billing logic |
| P1 | S01 / G0 | Поддерживаемая self-hosted поставка/лицензия/композиция |
| P2 | S09 / G4 future | Зрелость required features, весь stack, estimate затрат и сложность эксплуатации (не measured benchmark) |

Источники: exact official docs/code/release notes/known upstream tests (прочтённые тесты не являются executed runtime). Для каждой строки указывать requirement, version/edition/feature, concrete setting/contract, citation with date and precise section or Git range, historical evidence and compatibility, classification, SUPPORTED CANDIDATE/INCOMPATIBLE/UNKNOWN/NOT APPLICABLE, confidence/evidence limits и минимальный decisive runtime контроль. Не приписывать продукту возможность из рекламного описания. Не считать сам факт поддержки JWT, static audience mapper, SDK или sign-in доказательством RFC 8707. B — отдельный лабораторный control, не A+B grant.

Все V01/V20 в this task остаются NOT RUN / external BLOCKED, G4 NOT RUN, новых runtime PASS нет. При documentary incompatibility можно вынести NO GO конкретной arm без runtime, не подменяя этим результаты ранее пройденных тестов.

## 5. RS3 — обязательные индивидуальные вопросы

| Кандидат | Что повторно оценивать и условие перехода |
|---|---|
| A1 Keycloak | Контроль: online q5 не объединять со stable/offline. Проверить изменившиеся релизы и зрелость resource-indicators; direct RT rotation/resource/revocation, time and identity gaps. Новая версия/feature/config — новая arm. Offline alias вопрос только если есть доказательство корректного resource mapping, не расширять валидатор произвольно. |
| A6 Rauthy | Активная альтернатива: семантика extra client-id aud, исторический O10a, native callback, strict RT rotation, federation, group revoke. Не включать небезопасные resource/network флаги. |
| A2 Ory Hydra + Kratos | OSS/enterprise distinction, готовая поддерживаемая композиция с login/consent, strict resource/rotation, единая identity, end-to-end revoke/logout. Не переносить managed capabilities. |
| A3 ZITADEL | Отдельный static flow; старое DCR ограничение не переносить автоматически. Проверить AS resource handling и scope/aud constraints, edition/license, identity/rotation. |
| A4 authentik | Static OAuth provider, поддерживаемый RFC 8707, strict rotation, group revoke and self-host license/stack. Отложенный CIMD/DCR не закрывает неизвестность resource. |
| A8 FusionAuth | Community self-hosted static feature set и условия лицензирования; CIMD Enterprise не нужен сам по себе. Не считать платные функции бесплатными. |
| A5 Logto | Сохраняющийся O11. Найти supported zero reuse fix/config в конкретном релизе и прямое основание для целевой проверки family. Без этого HOLD/NO GO, не повторять штатные логины. |
| A7 Casdoor | I02 unsafe merge и O02/O15b: exact policy/fix and actual confidential/redirect contract. Не называть доказанной эксплуатацией без наблюдения. Если причина неясна — только предложение blocker-specific D0 control после согласования. |
| A9 AuthPlane | Specialist + ready IdP: прежний bootstrap BLOCKED, не отрицательный тест функций. Найти поддерживаемую готовую композицию, полные boundaries и оценку maturity. |
| A10 Authorizer | O02/O10a/O13/O14, static third-party resource vs vendor's own MCP; evidence fixes/config and adequate general IAM. Не закрывать security по одному positive flow. |
| A11 QAuth | Документальная оценка зрелости/готовой поставки/полноты IAM; если недостаточно — reserve/BLOCKED, не запускать ради количества. |

Подробные исходные причины, ссылки и открытые вопросы находятся в CANDIDATES.json. Обязательно рассмотреть все 11, даже если по отдельным принято stop на RS1/RS2. Для A5/A7/A10 known security blockers отдельно показать, что изменилось или почему не изменилось. Для A2/A9 (и иных обоснованных supported compositions) описать общий issuer/account mapping, login/consent, revoke/block и стоимость всего стека. Готовая композиция — самостоятельная arm, не суммировать результаты отдельно проверенных частей.

## 6. RS4 — shortlist и сравнительный план

Составить отдельные решения per arm:
- NO GO: доказанная несовместимость обязательного критерия в выбранной версии/режиме.
- HOLD: известный сохраняющийся blocker, требующий нового доказательства/исправления.
- BLOCKED: недоступны поставка/источник/необходимый факт; указать предпосылку.
- TARGETED CHECK CANDIDATE: конкретный неизвестный/спорный блокер, предложен узкий decisive D0 control без общего допуска.
- SHORTLIST CANDIDATE: документально жизнеспособная готовая конфигурация; остающиеся UNKNOWN имеют проверяемый oracle. Это лишь предложение к последующей локальной квалификации.
- RESERVE: отложенная проверка с причиной и условиями возврата.

Не складывать PASS различных профилей и не ранжировать по числу исторических PASS. Сначала hard security gates; затем сравнить maturity/experimental, maintenance/advisories, license/edition/paid dependency, готовность composition, удобство интеграции, full-stack infra estimates, actual session UX, backup/restore/upgrade, переносимость. Раздельно measured vs documented vs estimated vs unknown. Rust — допустимое преимущество сопровождения DESZO, не критерий безопасности. Для cost не придумывать текущие цены, фиксировать источник/валюту/дату и неопределённость. G4 остаётся открыт. Не исключать candidates за язык/БД или отсутствие удобного необязательного UI.

Желательный рабочий размер shortlist 2–4 arm при достаточных основаниях; это бюджетная рекомендация, не обязательная квота. Если доказательно пригодна одна или ни одной, отразить это. При равной жизнеспособности не назначать Keycloak победителем. Предложить согласование владельцу; никакого автоматического запуска следующего этапа.

**Подготовить проект будущего IAM-V1-QUALIFICATION-R (без исполнения):** для предложенных arm указать точные версии, feature flags, режимы, required stack, единые D0/0.2.0 oracle, прямые decisive controls по V08, V06/V07, V11–V14/V16 и историческим блокерам, затем V09/V10/V15, V02–V05/V17–V19 и remaining legacy. Сначала решающие локальные проверки; при доказанном mandatory FAIL остановить arm. Положительная диагностика не заменяет отрицательный AS invariant. Не выполнять проверки на чужих сервисах. Только собственные одноразовые синтетические стенды после отдельного допуска. Если ограничения метода не позволяют подтвердить обязательный тест, честно BLOCKED. Предложить варианты короткой timing диагностики с доказанной эквивалентностью; длительный >24h/семидневный эксперимент отдельно согласовать. Runtime budget по PROTOCOL: полный стек 4 vCPU / 4 GiB / 20 GiB, один кандидат/arm за раз, named volumes, bounded logs, cleanup только своего проекта; увеличение бюджета требует отдельного решения. Не запускать Docker сейчас.

## 7. Обязательные результаты и приёмка RS

| Артефакт по завершении rescreen | Содержание |
|---|---|
| `iam-v1-rescreen/SOURCES.json` | Baseline inputs, official URLs, retrieval dates, exact version/tag/commit, license/advisory, hashes/blob/digest if verified; недоступность явно |
| `iam-v1-rescreen/HISTORICAL-MAP.csv` | Все 11, прежние решения/материальные блокеры, applicability v1, конкретные evidence, reason |
| `iam-v1-rescreen/ARMS.json` | Фактически рассмотренные версии/редакции/режимы, stack, features, verified availability, unresolved requirements |
| `iam-v1-rescreen/SCREENING.csv` | S01–S09 per arm, mapping IAM/V/legacy, documentary verdict, evidence, gap, next control |
| `iam-v1-rescreen/V1-COVERAGE.csv` | V01–V20 per arm, полная карта 63 legacy в этой или отдельной таблице, applicability reasons; no new runtime PASS |
| `reports/IAM-V1-RESCREEN.md` + JSON | Сравнение, решения по всем 11, причины сохранённых/снятых блокеров, shortlist or no viable candidate, full-stack feasibility, limitations |
| `reports/IAM-V1-QUALIFICATION-R-draft.md` | Проект следующего сравнительного задания только если есть допустимые targeted/shortlist candidates; иначе decision request с причинами |
| `README.md` EXP-002 и root registry | Фактический статус после сдачи; не менять другие эксперименты |

Эти артефакты создаются по факту работы, не пустые заглушки. Исходные PROFILE/CASES, старый реестр и текущий planning CANDIDATES.json не перезаписывать: фактически найденные версии/решения — ARMS/SCREENING. Доказательства и исходные ссылки pin; секреты, персональные данные, сырые токены, OAuth-коды и журналы авторизации не сохранять. Ссылки на старые артефакты должны работать.

**Приёмка:** покрыты все 11 ID и все девять screening критериев по рассмотренным arm; все 20 V и 63 legacy имеют применимость/связь/причину; нет потери исторических FAIL; точная версия и edition (или явно BLOCKED), нет смешения runtime evidence; обязательные критерии не подменены convenience; explicit shortlist decision и минимальные next tests; независимое документальное ревью отдельно. Если результат неполный — REVIEW PENDING/BLOCKED, не фиктивный PASS. Author documentary PASS только за корректное исследование, не за безопасность продукта. Ни один вывод не закрывает локальный G1/G2, G3, G4 без требуемых доказательств.

Финальное сообщение исполнителя: commit, report, таблица всех 11 с version/edition и вердиктом, сохраняющиеся security blockers, рекомендуемые arm и почему, какие исключены и почему, затраты/риски как estimates, условия следующего шага. Реализацию, Docker и IAM-03 не запускать. До утверждения владельцем итогового shortlist и отдельной задачи IAM-V1-QUALIFICATION-R прежний статус online Keycloak BLOCKED / REVIEW PENDING, G1/G2 открыты, IAM-03 BLOCKED, production не допущен.
