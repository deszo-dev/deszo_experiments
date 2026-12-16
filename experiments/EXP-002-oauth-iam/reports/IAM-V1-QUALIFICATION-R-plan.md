# IAM-V1-QUALIFICATION-R — сравнительная проверка Keycloak, AuthPlane и Rauthy

**Статус:** PLANNED / NOT RUN  
**Дата:** 2026-12-16  
**Профиль:** утверждённый [DESZO IAM v1 / 0.2.0](../iam-v1/PROFILE.md), без изменений.  
**База:** [e195bcc](https://github.com/deszo-dev/deszo_experiments/commit/e195bcc1065aa1b07edd2741d02a4bbabad114d5).  
**Машиночитаемый объём:** [SCOPE.json](../iam-v1-qualification-r/SCOPE.json).

## 0. Мандат и результат

Получить решающие доказательства по трём архитектурным направлениям после [IAM-V1-RESCREEN](IAM-V1-RESCREEN.md). Не назначать Keycloak победителем заранее. Предыдущий [проект](IAM-V1-QUALIFICATION-R-draft.md) остаётся неизменным историческим документом; настоящее задание определяет актуальный объём работ. Рецензия отметила достаточность документального screening, но необходимость сохранить Rauthy для целевого разрешения блокеров и отложить платный FusionAuth. Не считать это независимым runtime-повтором.

| Направление | Конфигурация | Разрешённый объём после начала задания |
|---|---|---|
| A | **A1-ON: Keycloak Community 26.8.3**, online + resource-indicators | Сравнительный контроль. Полная локальная квалификация только после решающих проверок и при отсутствии обязательного блокера. |
| B | **A9-MINT: AuthPlane OSS 0.2.5 + Keycloak Community 26.8.3 stable** | Только проверка готовности поддерживаемой композиции; вернуться к владельцу до полной квалификации. |
| C | **A6-SINGLE: Rauthy OSS 0.38.4**, один узел | HOLD, сначала документально разрешить O10a и обосновать возможность целевой проверки. Только затем узкие D0-контроли. Не запускать при доказанной несовместимости. |
| Резерв | A8-E FusionAuth Essentials 1.72.0 | Коммерческий резерв. Не покупать, не активировать платную/пробную редакцию, не разворачивать в этом задании. |

Результаты B/C могут стать основанием для отдельного расширения сравнительной квалификации, но не получают автоматический полный GO в этом задании. Если A несовместим, это не отменяет независимую проверку B/C в их допустимом объёме. Если все направления закрываются, представить доказанное решение и варианты владельцу, не ослаблять профиль и не возвращаться автоматически к другим кандидатам. Logto, Casdoor, Authorizer и остальные сохраняют решения rescreen. Не расширять рынок.

**Публикация этого плана не запускает испытаний.** При последующей передаче задания исполнителю разрешена только оговорённая локальная лабораторная работа на собственных одноразовых D0 стендах. Внешние Google/ChatGPT/Codex, реальные данные, production, публичный хост, платные действия и IAM-03 не входят в мандат. Не создавать собственный AS, не патчить или форкать провайдера, не изменять/подменять выданные токены и протокольные ответы, не использовать небезопасные обходы TLS, сети и проверок назначения. Доступны штатные конфигурации, поддерживаемые API, минимальный прикладной адаптер и обычные позитивные/негативные проверки OAuth/MCP инвариантов на своей лаборатории. Если прямое испытание недоступно по методическим или техническим причинам, отметить BLOCKED, а не заменять его повторным позитивным входом. Никакой проверки чужих сервисов.

## 1. Замороженные входы и неизменяемый oracle

- [PROFILE.md](../iam-v1/PROFILE.md), [profile.json](../iam-v1/profile.json), [CASES.json](../iam-v1/CASES.json): 12 IAM-требований, 20 V-сценариев, 63 legacy; единственный нормативный продуктовый профиль. [PROTOCOL 0.1.0](../PROTOCOL.md) и [D0](../iam-00/D0.json) — метод и синтетический набор с изменениями 0.2.0.
- [IAM-V1-QUALIFICATION](IAM-V1-QUALIFICATION.md), [q5 online configuration](../iam-v1-qualification/profile.json), [run 8dadd5d3e9](../runs/iamv1q-resource-8dadd5d3e9/cases.json), [review pending](IAM-V1-QUALIFICATION-review.md): 26.8.2 online 4 PASS и 16 BLOCKED; stable NO GO; offline q3 NO GO конкретной конфигурации. Не переносить PASS на 26.8.3.
- [IAM-V1-RESCREEN](IAM-V1-RESCREEN.md), [ARMS](../iam-v1-rescreen/ARMS.json), [SCREENING](../iam-v1-rescreen/SCREENING.csv), [SOURCES](../iam-v1-rescreen/SOURCES.json), [V1-COVERAGE](../iam-v1-rescreen/V1-COVERAGE.csv), [LEGACY-COVERAGE](../iam-v1-rescreen/LEGACY-COVERAGE.csv), [HISTORICAL-MAP](../iam-v1-rescreen/HISTORICAL-MAP.csv), [SELECTION](../iam-v1-rescreen/SELECTION.md).
- [IAM-01R](IAM-01R.md), [IAM-02](IAM-02.md), [IAM-02R](IAM-02R.md), [IAM-SEC-FINAL](IAM-SEC-FINAL.md), [IAM-KEYCLOAK-FINAL](IAM-KEYCLOAK-FINAL.md): исторические условия и неисчезнувшие замечания.
- [Rauthy O10a, выбранный IAM-01R](../runs/iamr-a6-39b201e344/cases.json), [другая попытка](../runs/iamr-a6-6a3dca6d70/cases.json), [AuthPlane 0.2.4 bootstrap](../runs/iam01-a9-7fcd70539f/manifest.json): основания целевых направлений.
- [Драфт сравнительной проверки](IAM-V1-QUALIFICATION-R-draft.md) — исторический источник общих oracle, не актуальный shortlist.

Не редактировать исторические входы, профиль, исходные сценарии, отчёты, review placeholders, хеши, манифесты и результаты. При чтении legacy mapping брать объединение прямых и обратных связей, как в rescreen (M04a/V07); не чинить frozen CASES. Новая редакция требований возможна только по отдельному решению владельца. Строгая zero-grace ротация public MCP, AT 300 с, RT idle 604800 с, user/client revoke, один внешний MCP и один ресурс на grant, безопасная static регистрация и стабильная identity, независимый обычный App logout и read-only остаются обязательными. Никаких per-grant ID, A+B positive control, абсолютных 24 ч, 30-секундной обязательной проверки отзыва, обязательного Management API per read или платных операций.

## 2. R0 — документальная верификация и freeze до запуска

Сначала сверить относящиеся к A/B/C записи rescreen и материальные первичные источники. Запустить автономную проверку [iam-v1-rescreen/verify.py](../iam-v1-rescreen/verify.py) в рабочей копии, зафиксировать результат и ограничения (это проверка целостности, не независимый security audit). Сопоставить исходные версии/релизы, license, edition, доступность поставки, security fixes, документированные feature flags, конкретные [upstream commits и OCI locks](../iam-v1-rescreen/ARMS.json). Проверять именно зафиксированные релизы; не использовать плавающий latest tag. При существенном advisory или изменении версии — записать новый отдельный arm и запросить решение, если это меняет объём задачи; не переносить PASS. Точные версии не объявлять latest автоматически. Установить применимые текущие OAuth/OIDC, RFC 9700, 6749, 7636, 8252, 8707, 9207, 9728, 7009, 8725, MCP и официальный контракт статических [ChatGPT](https://developers.openai.com/plugins/build/auth), [Codex](https://developers.openai.com/codex/mcp/). Не требовать все новые draft-варианты без применимости. При обнаружении противоречия 0.2.0 стандарту или реальному клиенту — отдельное решение, не скрытая смена oracle.

Для каждой допустимой конфигурации зафиксировать отдельный execution profile, источники/хеши, image index/platform digest, все зависимости, TLS, client auth modes, callback, token settings, feature flags, D0 fixture/oracle, code commit, методы и критерии остановки **до** измерений. Не выдавать состояние контейнера или метаданные за успешное выполнение протокола. Если prereq недостижим, BLOCKED. Новые лабораторные configs не заменяют предыдущие.

| Arm | Исходная цель для freeze |
|---|---|
| A1-ON | Те же поддерживаемые параметры, что [q5 online](../iam-v1-qualification/profile.json), на 26.8.3. Только resource-indicators сверх стабильной базы, никакого offline/CIMD; static clients, revokeRefreshToken=true, refreshTokenMaxReuse=0, AT 300, code 60, SSO/agent idle 604800 и max 2592000, App idle/max 1800/28800 — лабораторный выбор, не новый product max. Проверить реально включённые регистрации/consent. |
| A9-MINT | AuthPlane Mint, один доверенный Keycloak OIDC upstream, Keycloak stable без resource-indicators, собственный issuer AuthPlane для MCP, без Broker/passthrough/token exchange. SQLite + PostgreSQL. Static clients, целевые 300s/604800s — доказать настройки именно static, не выводить из DCR defaults. |
| A6-SINGLE | Один экземпляр Rauthy, явное согласие, A-only allowed_resources, без посторонних aud, штатная нулевая grace, целевые AT/RT. Не принимать буквальную настройку lifetime=7d без проверки точки отсчёта. Настройки безопасности ресурсов/сети не ослаблять. Freeze runtime только после C0. |

Бюджет полного стека 4 vCPU / 4 GiB RAM / 20 GiB disk, один arm за раз; логически независимые направления могут проектироваться параллельно, но не запускать несколько полных стеков одновременно. Учитывать AS, IdP, БД, UI/worker, proxy и обязательные зависимости; отдельно указать затраты test harness, но не скрывать его потребление при оценке доступности среды. Docker Desktop/WSL2, host/guest space, CPU/memory caps, bounded logs, named volumes, preflight, ephemeral CA, loopback/private lab only, проверка TLS, ограничение исходящих соединений лабораторной средой и получение официальных поставок при необходимости. Cleanup только своих проектов, no global prune. Превышение бюджета, длительная проверка более суток или полный семидневный эксперимент требуют отдельного согласования. Не обещать получение результатов вне выполненной задачи.

## 3. Направление A — Keycloak: решающие проверки, затем квалификация

### A0. Предпосылки

Сверить 26.8.3 с источниками rescreen: [Profile.java](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/common/src/main/java/org/keycloak/common/Profile.java#L208), [resource handling](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/services/src/main/java/org/keycloak/protocol/oidc/resourceindicators/ResourceIndicatorsPostProcessor.java#L21-L111), [rotation](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/services/src/main/java/org/keycloak/protocol/oidc/refresh/AbstractRefreshTokenProvider.java#L145-L176), [group consent revoke](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/services/src/main/java/org/keycloak/services/managers/UserConsentManager.java#L48-L63). Проверить поддержку нужной версии/функции, отметить experimental policy и риск сопровождения. Локальная оценка не является согласием на experimental в production. Stable не переоткрывать для MCP, offline q3 не исправлять добавлением произвольного alias.

### A1. Решающие mandatory controls

Использовать D0, два отдельных агента, App BFF, самостоятельный B-control, несколько SSO контекстов и минимум два разных пользователя/tenant. Различать provider, client и RS. Поддерживаемые стандартные запросы внутри собственной disposable lab; ожидаемые исходы фиксируются до запуска. Не сохранять сами credentials или токены. Обычных положительных контролей ровно столько, сколько нужно для подтверждения исходной работоспособности каждой проверки.

| Порядок | Сценарии | Условие подтверждения |
|---|---|---|
| A1.1 — rotation | V08, O11/O12/M14 | Действующий public RT заменяется; предшественник немедленно непригоден; после выявленного повтора активная цепочка/связанное разрешение не обновляется; конкуренция и неопределённый ответ не оставляют неконтролируемых действующих продолжений. Прямые наблюдения AS, не вывод из readback, сериализации клиента или ручного revoke. |
| A1.2 — resource | V06/V07, M04a/b, M05a/b, M06a/b, O10a/b | A-only grant, canonical resource на применимых стадиях, direct AS confinement для неизвестной цели и B вне исходного разрешения; законный B — отдельный контроль. Scope не расширяется, принятое сужение действительно действует. Gateway отвергает неподходящие issuer, purpose, audience, invalid/expired/unverifiable tokens. Не требовать A+B. |
| A1.3 — lifecycle | V11–V14/V16, O13a/b, I05 | Отзыв всей группы одного user/client в разных контекстах, остальные клиенты и пользователи работают; прямое подтверждение прекращения новой выдачи из старых цепочек, включая после свежего consent; pending/failed revoke не выдаётся за успешный; локальная блокировка немедленна. |
| A1.4 — time | V09/V10/V14/V15 | Exact AT 300, idle 7d, actual session max, renewal beyond prior 24h policy, обычный App logout сохраняет внешние подключения. Обе стороны границ и отличие idle от абсолютного срока. |

При доказанном обязательном FAIL прекратить данную arm и отметить оставшиеся проверки NOT RUN; не подменять основной результат дополнительными успешными логинами. Если необходимый прямой контроль недоступен, BLOCKED по соответствующему сценарию и явно объяснить причину; повторять только при новой предпосылке. Можно выполнить независимый короткий обязательный блок при наличии отдельной ценности для решения, но не выдавать частичные результаты за локальный GO. Проверку прекращения семейства не подменять удалением consent или числом sessions в Admin API. Прямой результат AS и решение RS фиксировать раздельно.

**Timing method:** сначала supported accelerated diagnostic profile либо документированное тестовое время; отдельно exact-config readback и исходники/официальный механизм. Не менять часы хоста, не переносить PASS сокращённой arm на целевую без проверенной эквивалентности механизма, округления, nbf/exp, cache/cleanup, SSO и concurrency. Зафиксировать активность другого клиента и absolute max; не выдавать ответ `refresh_expires_in` за наблюдение границы. При недостаточности доказательств V09/V10 остаются BLOCKED и нужен отдельный согласованный длительный тест. Для V14 учитывать исходный exp свежего AT, clock skew, время до подтверждения отзыва и последующий доступ отдельно; ранний локальный отказ допустим, не считать длительность контрольного запроса остаточным временем доступа.

### A2. Остальные обязательные локальные условия

После решающих блоков и при отсутствии установленного blocker довести V02–V19 и применимые legacy на одной точной A1-ON конфигурации. Обязательны P0 security (PKCE, точность callback/host/path при native port exception, actual confidential authentication, code/transaction binding, issuer/state/nonce, no unsafe flows, scopes, no URI token/browser leaks), стабильная identity и safe link/unlink либо доказанное безопасное отключение, scoped Admin API и audit, static modes, discovery/metadata, read-only object/tenant policy, официальный SDK (отдельно pre-authorized transport и штатный OAuth flow). DCR/CIMD не нужны; если маршрут объявлен/включён, подтвердить безопасное ограничение, не присваивать N/A без reviewed rationale. O15a draft compatibility хранить отдельно; O15b обязателен в выбранном legacy exchange.

Для V07 проверять purpose независимо от aud; для V17 — отсутствие неразрешённого доступа к объекту/tenant даже при корректном AT и отозванном локальном праве; V18 — никакой записи, скрытого запуска, платных или сетевых бизнес-действий. V01/V20 external остаются NOT RUN/BLOCKED. Использовать минимальный read-only gateway/harness, не строить production Accounts. Прежние четыре авторских PASS 26.8.2 повторить в текущей полной конфигурации или честно оставить неподтверждёнными; совпадение отдельных Java-файлов не доказывает идентичность всей поставки.

## 4. Направление B — AuthPlane + Keycloak: только feasibility

### B0. Поддерживаемый bootstrap и границы доверия

[AuthPlane 0.2.5 source](https://github.com/AuthPlane/authserver/tree/55467ae2db051314cdc78d63b5124eb270881cd2), [локальный upstream contract](https://github.com/AuthPlane/authserver/blob/55467ae2db051314cdc78d63b5124eb270881cd2/docs/guides/deploy/hardened-deployment.md#L96-L116), [oidc_binding.go](https://github.com/AuthPlane/authserver/blob/55467ae2db051314cdc78d63b5124eb270881cd2/internal/services/oidc_binding.go#L26-L44), [oidc.go](https://github.com/AuthPlane/authserver/blob/55467ae2db051314cdc78d63b5124eb270881cd2/internal/services/oidc.go#L75-L111), [token contract](https://github.com/AuthPlane/authserver/blob/55467ae2db051314cdc78d63b5124eb270881cd2/docs/concepts/tokens-and-claims.md#L107-L149), [grant_admin.go](https://github.com/AuthPlane/authserver/blob/55467ae2db051314cdc78d63b5124eb270881cd2/internal/services/grant_admin.go#L117-L148).

Проверить причину прежнего bootstrap BLOCKED 0.2.4, если её можно установить по архиву. Не считать исправлением факта только новый релиз. Подготовить штатный isolated TLS IdP, точную trust configuration и закреплённый upstream issuer; документированный режим доступа к собственному внутреннему IdP допустим исключительно в границах доверенной локальной сети с явным ограничением исходящих соединений. Не отключать валидацию TLS, не открывать сеть для произвольных metadata URL и не переносить лабораторные исключения на CIMD/другие режимы. При отсутствии безопасного поддерживаемого bootstrap — BLOCKED и остановка B.

### B1. Минимальные решающие контроли композиции

| ID | Вопрос | Критерий положительного feasibility |
|---|---|---|
| B1.1 | Готовая поставка | Стабильный Keycloak и AuthPlane стартуют в заявленном бюджете, штатная discovery/JWKS и federation работают, trust/issuer не теряются после штатного перезапуска. |
| B1.2 | Единая идентичность | У двух синтетических пользователей, в том числе с одинаковым email в независимых IdP identity, есть проверяемая однозначная связь между App identity и AuthPlane identity. Прочитать конкретный supported claim/API/mapping, показать источник истины, неизменность при повторном входе и смене email. Не требовать одинаковые строки sub; не использовать email, догадки, произвольную подстановку ID или самописную трансляцию токенов. Сама внутренняя связь AuthPlane с upstream subject ещё не доказывает внешний контракт Accounts. |
| B1.3 | Static MCP | Два отдельные заранее зарегистрированные клиента, code/S256/consent, корректные callback/issuer, собственный AuthPlane AT для A, обычный read-only MCP вызов. BFF/Keycloak/Google/ID tokens не принимаются MCP. Точное действие AT 300 и RT idle 604800 settings для static clients; обычное обновление не меняет target. Недостаточно показать только DCR default или vendor own MCP. |
| B1.4 | Отзыв и блокировка | Документировать и ограниченно проверить user/client revoke и независимость соседнего клиента/пользователя, ordinary App logout и прекращение доступа при блокировке. Показать обе стороны композиции: запрет DESZO, состояние IdP и AS. |
| B1.5 | Частичное выполнение cascade | В поддерживаемом контракте RevokeConsent допускает partial success с успешным ответом операции. Установить наблюдаемый способ подтверждения полного прекращения новой выдачи и обработки незавершённости; локальный pending deny сохраняется при недоступности/перезапуске, не переходить в REVOKED по одному успешному HTTP ответу. Не требовать атомарный распределённый commit как новый продуктовый критерий. Если подтверждение недостижимо — BLOCKED. |

Результат B: FEASIBLE FOR NEXT QUALIFICATION / BLOCKED / NO GO, с доказательствами по B0/B1 и отдельными V/legacy gaps. Даже FEASIBLE не означает V08/G1/G2 PASS и не разрешает R1–R5 из старого драфта в полном объёме. Для полного сравнительного прогона AuthPlane нужен отдельный согласованный следующий этап. Не разворачивать собственный IAM bridge, кроме минимального supported прикладного mapping/adapter в границах готового контракта.

## 5. Направление C — Rauthy: снять конкретные блокеры или остановиться

### C0. Документальный gate для O10a (обязателен до Docker)

В [двух исторических запусках IAM-01R](../runs/iamr-a6-39b201e344/cases.json) [и повторе](../runs/iamr-a6-6a3dca6d70/cases.json) зафиксированы O10a FAIL, HTTP 200, `execute_removed=false`. В rescreen [0.38.4](../iam-v1-rescreen/ARMS.json) не найдено исправление. Дополнительное ревью проверило точный тег:

- [refresh_token.rs](https://github.com/sebadob/rauthy/blob/92871be3c3bd478d9e6e003acfe079aeb2750813/src/service/src/oidc/grant_types/refresh_token.rs#L24-L45): в вызов обновления передаются client, RT, resource и request; передача requested scope отдельно не видна.
- [validation.rs](https://github.com/sebadob/rauthy/blob/92871be3c3bd478d9e6e003acfe079aeb2750813/src/service/src/oidc/validation.rs#L337-L381): используются сохранённый scope и при соответствующем режиме текущий consent.
- [RFC 6749 §6](https://www.rfc-editor.org/rfc/rfc6749.html#section-6) и [frozen O10a](../iam-00/CASES.json): запрос scope при refresh не должен расширять исходное разрешение; согласованный oracle требует отсутствия полномочий шире запрошенных и исходных при принятом сужении.

Проследить весь штатный путь обработки request scope, DTO/параметры, config, consent и выдачу AT/RT в точном релизе; сверить предыдущий harness и то, что действительно был отправлен narrower scope. Разделить запрошенное сужение при refresh и административное изменение/отзыв consent. Проверить официальный поддерживаемый способ соблюдения O10a, включая корректный отказ неподдерживаемого запроса по применимому нормативному контракту и oracle, без самодельного переписывания токена. Не выдавать обязательный запрет на выполнение в read-only Gateway за AS scope narrowing. Не считать O10a N/A просто потому, что MCP v1 читает; при необходимости безопасные синтетические read-only scopes образуют отношение широкого и узкого набора прав без операций записи.

**Решение C0:**
- Если в точной конфигурации установлен дефект/несовместимость без поддерживаемого пути, NO GO для данного профиля (исторический FAIL сохранить), C1 NOT RUN.
- Если сведений недостаточно, HOLD/BLOCKED, указать конкретную недостающую предпосылку; не повторять уже объяснённые положительные входы.
- Если найден поддерживаемый путь либо конкретная проверяемая конфигурационная/методическая причина прежнего FAIL, зафиксировать основание и точный узкий D0 oracle, после freeze разрешено выполнить C1. Не менять версию/режим задним числом. Если нужен новый релиз или изменение требований, сначала решение владельца, не реализация исправления ядра.

### C1. Только целевые проверки после C0

| ID | Тема | Условие |
|---|---|---|
| C1.1 | O10a/O10b | Первым проверить корректное сужение и запрет расширения в принятом supported режиме, прямой AS результат, verified actual scope. При подтверждённом обязательном FAIL остановиться; без этого никакой широкой квалификации. |
| C1.2 | M04a/V06/V07 | Rauthy добавляет client ID в aud. Доказать точное значение и роль именно как non-resource identifier по IAM-07; отдельно проверяемая изоляция A/B и direct AS confinement, включая unknown/out-of-consent. Не ослаблять валидацию общим допуском дополнительных aud. Исторический singleton FAIL остаётся в прежней матрице. |
| C1.3 | V08 | Нулевое grace допустимо документированно только на одном узле ([config](https://github.com/sebadob/rauthy/blob/92871be3c3bd478d9e6e003acfe079aeb2750813/book/src/config/config.md#L2461-L2480)). Проверить strict rotation, family termination, безопасное восстановление и применимость nbf/clock policy по прямым наблюдениям AS. Нулевое значение само по себе не PASS. Не утверждать HA пригодность. |
| C1.4 | V09/V10 | В [token_set.rs](https://github.com/sebadob/rauthy/blob/92871be3c3bd478d9e6e003acfe079aeb2750813/src/service/src/token_set.rs#L557-L568) exp RT привязан к AT exp. Установить точный effective idle от выдачи/последнего обновления, nbf, 300s AT, поддерживаемый способ конфигурации 604800s и фактические границы. Не считать literal 7d равным нужному сроку без доказательства. Диагностическое ускорение/длительность по правилам A1.4. |
| C1.5 | O06b/O15a, V02/V11–V16 | Проверить применимость конкретного native callback, issuer, static auth; O15a отдельно по фактическому профилю. Оценить оставшиеся supported identity/linking/group revoke и независимость сессий, только необходимый локальный контроль, без полного прогона. |

Запрещены произвольное изменение callback для сокрытия FAIL, отключение защиты network/resource, маскирование AS поведения фильтром Gateway или внедрение собственного token endpoint. Для C достаточно документально доказанного NO GO/HOLD, если C0 не открывает путь; отрицательный результат является полезным результатом. При благоприятных targeted observations представить предложение полноценной квалификации Rauthy отдельным этапом. Не обещать общий GO на основе этих проверок.

## 6. Общие правила доказательств, применения и остановки

- Статусы PASS/FAIL/BLOCKED/NOT RUN/N/A с применимостью; N/A только с конкретным reviewed rationale. Documentary INCOMPATIBLE/SUPPORTED CANDIDATE/UNKNOWN отдельно от runtime. Отличать G0 поставку, G1 security, G2-IAM, G2-MCP, G3, G4. У B/C targeted scope не выдаёт G1/G2 PASS даже при успешных подслучаях. Отсутствие полного результата не является FAIL продукта.
- Использовать exact arm, не склеивать разные версии, режимы, time diagnostics или несовместимые попытки. Freeze правила выбора серии до запуска, сохранять все фактические попытки, не выбирать по числу PASS. Старые наблюдения и новые результаты отделены. Для каждой arm показать 20 V и 63 legacy хотя бы с NOT RUN/BLOCKED и причиной; для локального GO A все применимые обязательные подусловия должны быть закрыты на одной точной конфигурации.
- При невыполнимом обязательном инварианте прекратить соответствующую arm и не наращивать количество положительных контролей. Если метод не даёт прямое решение AS, указать конкретный blocker, без подмены readback/RS/client моделью. Нельзя обходить ограничения платформы, изоляции или метода. Другие разрешённые направления независимо сохраняют свой статус.
- Сохранять sanitized statuses, точные параметры/версии, проверяемые сравнения, phase, UTC/monotonic elapsed, test scope, источник, evidence ID, cleanup. Не сохранять bearer/refresh tokens, cookies, OAuth codes, PII, секреты, ключи, raw authorization request/response, дампы БД. Проверять отсутствие внешнего побочного эффекта; при его появлении остановить и очистить собственную лабораторию.
- Независимое ревью и необходимый повтор решающих контролей на свежем D0 после авторского исполнения. Если независимого исполнителя нет — EXPLORATORY / REVIEW PENDING. Проверка хешей не заменяет независимый runtime repeat. Не объявлять принятым production-risk experimental, пре-1.0 или HA.

## 7. Обязательные артефакты и сдача

Сохранять исходный [SCOPE.json](../iam-v1-qualification-r/SCOPE.json) неизменным, создавая execution profiles и evidence отдельно.

| Путь | Результат |
|---|---|
| `iam-v1-qualification-r/SCREENING.md` | R0, A0, B0, C0; точные источники и причины допуска/остановки; root cause O10a и expiry interpretation |
| `iam-v1-qualification-r/arms/*.json`, `sources.json`, `images.json` | Freeze фактически рассматриваемых версий/config/locks, oracle, метод, scope, budget |
| `iam-v1-qualification-r/README.md` и минимальный harness/adapter при необходимости | Воспроизведение, границы, команды, очистка; переиспользовать предшествующие стенды, не создавать production сервисы |
| `runs/iamv1qr-*/manifest.json`, `cases.json` | Только реальные попытки и обезличенные наблюдения, включая отрицательные результаты и cleanup |
| `reports/IAM-V1-QUALIFICATION-R.csv`, `iam-v1-qualification-r/legacy-coverage.csv` | 20 V × каждое рассматриваемое направление/точная arm и 63 legacy mappings, отдельные targeted B/C subcases, historical vs new assessment |
| `reports/IAM-V1-QUALIFICATION-R.md`, `IAM-V1-QUALIFICATION-R.json` | Отдельные вердикты A/B/C, причины, фактические сроки, доказательства, gates и рекомендации, residual risks |
| Отдельное независимое ревью | Оценка достаточности доказательств и повторов, не подменять отчёт исполнителя |
| README EXP-002 и root index | После исполнения — фактические результаты, ссылки; не менять другие эксперименты |

Если C0/B0 остановлены документально, достаточно источников, screening, размеченной матрицы и итогового отчёта; не создавать фиктивные runs или пустой код. Если R0 выявил недоступность необходимых артефактов, допускается partial result с явным blocker. Для всех направлений обязательно сохранить исторические результаты NO GO и HOLD, точную область и причины. Не изменять оригинальный rescreen report/ARMS, новый scope — решение об очередности и объёме следующей работы, не переписывание исторического screening.

## 8. Правила решения после задачи

A: локальный GO для предложения отдельного IAM-03 возможен только при закрытии G0/G1/нужных G2 на точной конфигурации и независимом подтверждении; иначе BLOCKED/NO GO/CONDITIONAL LOCAL CANDIDATE с конкретными условиями. Риск experimental до production остаётся отдельным решением.

B: FEASIBLE означает лишь возможность предложить полноценную сравнительную квалификацию AuthPlane + Keycloak. C: TARGETED CLEAR означает, что разрешённые конкретные блокеры закрыты либо обоснованно переоценены, а оставшиеся gates открыты. В обоих случаях вернуть владельцу решение о следующем объёме. Не представлять их менее полное покрытие как автоматический проигрыш Keycloak и не объявлять победителя по количеству PASS.

FusionAuth Essentials отложен, цена self-host и entitlement остаются UNKNOWN; обсуждать коммерческую поставку отдельно. Не заменять её бесплатной Community с другим контрактом. Другие кандидаты не возвращать в runtime автоматически.

В итоговом ответе дать таблицу A/B/C: exact release/edition, что подтверждено, что осталось, вердикт, G0/G1/G2-IAM/G2-MCP, числа PASS/FAIL/BLOCKED/NOT RUN/N/A, почему остановились, какой следующий шаг возможен; ссылки на коммит и отчёт. Сравнить только сопоставимые доказательства. G3 (V01/V20 реальных клиентов) остаётся BLOCKED до отдельного допуска и нужных локальных gate, G4 NOT RUN. Production не допущен.

**Результат задачи — доказательное решение о жизнеспособности конкретных конфигураций, а не обязательный выбор IAM.**
