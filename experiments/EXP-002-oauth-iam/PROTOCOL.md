# EXP-002 — OAuth 2.1 & IAM: validation and benchmark protocol

**Revision:** 0.1.0  
**Status:** PROPOSED / NOT RUN  
**Date:** 2026-12-14  
**Parent:** [Experiment description](README.md)

Документ фиксирует план сравнения, а не результаты. Пороговые значения и состав кандидатов — предлагаемые лабораторные условия. Уточнить их в IAM-00 до первого прогона, записать редакцию и получить независимое ревью. После freeze менять критерии только через новую редакцию с повторением затронутых проверок. Не выбирать победителя по маркетинговому заявлению, количеству GitHub stars, языку или одному успешному логину.

## 1. Вопросы и scope

1. Какие готовые решения дают безопасный Authorization Code + PKCE и совместимость с текущим профилем MCP?
2. Какие из них позволяют независимо от способа входа выдавать стабильную идентичность пользователя и ограниченные токены для разных ресурсов?
3. Что требуется от интеграционного кода, конфигурации, дополнительных сервисов и внешних провайдеров?
4. Каковы эксплуатационная сложность, фактические ресурсы, лицензия и TCO полной конфигурации?
5. Есть ли один приемлемый вариант для IAM и MCP, либо нужны разные готовые компоненты?

Основной профиль — self-hosting с контролем над хранением и конфигурацией. SaaS — отдельная необязательная контрольная группа, не смешивать с self-hosted по измерениям CPU/RAM. Это рабочая гипотеза выбора, не запрет облачных продуктов. Состав и бюджет коммерческих вариантов согласуются отдельно до платных действий.

В scope: OAuth/OIDC, login/federation, access/refresh, client registration, scopes/resource audience, sessions/consent, ключи, service accounts, жизненный цикл пользователя, совместимость браузера, нативного клиента, HTTP MCP, admin API, операционные характеристики и лицензия.

Вне scope: собственный Authorization Server или IdP, форки/патчи протокольного ядра, самописный выпуск/обмен токенов для исправления несовместимости, production IAM, миграция реальных пользователей, полноценный UI DESZO, биллинг, реализация research_exec, публикация в магазине ChatGPT, проверка юридической личности разработчика. Token Exchange, DPoP, mTLS, RAR, PAR, Device Flow, SCIM, SAML и enterprise SSO — дополнительные возможности для inventory, не блокеры базового профиля, если IAM-00 не установит иное.

## 2. Нормативная база и версия профилей

На 2026-12-14 OAuth 2.1 — Internet-Draft, а не завершённый RFC. Фиксировать точные редакции и отличия требований; нельзя выдавать прохождение subset-тестов за официальную сертификацию.

| ID | Источник | Использование |
|---|---|---|
| S1 | [OAuth 2.1 draft-18, 2026-12-11](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18) | целевой современный OAuth-профиль |
| S2 | [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) | security BCP; применимые MUST/SHOULD |
| S3 | [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636), [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252), [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207) | PKCE, native apps, issuer identification |
| S4 | [OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html), [OIDC Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html), [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414) | идентификация и discovery |
| S5 | [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009), [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662), [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) | revoke/introspection/JWT profile при применимости |
| S6 | [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707), [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) | resource indicators и resource metadata |
| S7 | [RFC 7591](https://www.rfc-editor.org/rfc/rfc7591), [CIMD draft-03](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03) | способы регистрации/идентификации клиента |
| S8 | [MCP Authorization 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) | профиль HTTP MCP; содержит собственные ссылки на более ранние drafts |
| S9 | [OpenAI Plugin Authentication](https://developers.openai.com/plugins/build/auth) | требования ChatGPT/Codex и режимы клиента |
| S10 | [Google OIDC](https://developers.google.com/identity/openid-connect/openid-connect) | внешний IdP для входа в DESZO |

В IAM-00 сохранить дату получения и хеши версионированных документов/допустимых локальных snapshots, точные разделы требований и применимость к ролям AS/RS/client. Отдельно проверить ссылки MCP на OAuth 2.1 draft-13 и CIMD draft-00 против S1/S7. Не подменять профиль MCP более поздней редакцией OAuth без анализа изменений. Изменяемую документацию OpenAI зафиксировать на дату проверки и отдельно фиксировать фактическое поведение клиентских версий.

Профили оценки:
- P0: OAuth 2.1 security baseline (выбранные требования S1–S3) для public/confidential клиентов, grant types и refresh.
- P1: OIDC IAM для first-party web/native clients, external identity, сессии и административный API.
- P2: HTTP MCP 2026-07-28, включая discovery, resource binding, PKCE и допустимую идентификацию клиента. SHOULD (CIMD) не превращать в нормативное MUST; DCR или pre-registration могут быть допустимы, но отдельно проверить поддержку реальными клиентами.
- P3: интеграция ChatGPT/Codex по S9, Google как внешний IdP, end-to-end resource authorization.
- P4: эксплуатация и безопасность выбранной поставки.

Различать OAuth 2.0 + BCP, проверенные свойства целевого OAuth 2.1 draft, MCP interoperability и заявления о полной conformance. Старое обозначение OAuth 2.0 само по себе не исключает продукт. JWT/opaque — допустимые варианты; профиль RFC 9068 проверять только если заявлен, не требовать его от opaque.

## 3. Кандидаты: только готовые продукты

Начальный discovery pool (не ranking, не результаты аудита, не обязательство развернуть каждый продукт). В IAM-00 расширять поиск, если найдены существенные альтернативы; каждое исключение фиксировать с причиной.

| ID | Продукт | Начальная категория / что проверить | Источник |
|---|---|---|---|
| A1 | Keycloak | комплексный IAM; готовность MCP-функций и feature flags | [project](https://www.keycloak.org/), [MCP guide](https://www.keycloak.org/securing-apps/mcp-authz-server) |
| A2 | Ory Hydra + поддерживаемый identity/login/consent stack | OAuth/OIDC AS; оценивать целую композицию, включая UI и зависимости | [Hydra](https://www.ory.sh/hydra/), [Kratos](https://www.ory.sh/kratos/) |
| A3 | ZITADEL | комплексный IAM; organizations, федерация, OAuth/MCP | [project](https://zitadel.com/) |
| A4 | authentik | IdP/IAM; возможности OAuth provider и администрирования | [project](https://goauthentik.io/) |
| A5 | Logto | application IAM; resource indicators, клиентские режимы, отличия cloud/self-hosted | [docs](https://docs.logto.io/) |
| A6 | Rauthy | Rust IdP; проверить функциональную полноту независимо от языка | [source](https://github.com/sebadob/rauthy) |
| A7 | Casdoor | готовый IAM; проверить фактические grant types, безопасность и federation | [project](https://casdoor.org/) |
| A8 | FusionAuth | готовый self-hosted/коммерческий IAM; проверить границы бесплатной редакции и нужных функций | [project](https://fusionauth.io/) |

Дополнительная SaaS-группа по согласованию: Auth0, WorkOS, Clerk и иные продукты, если подходят по контрактам. Не считать наличие OAuth-клиента для Google или OAuth-доступа к собственному vendor API доказательством возможности выдавать токены для произвольного DESZO resource server. Dex и другие federation-компоненты можно оценить в готовой композиции, но не считать автоматически полноценным AS для MCP.

Первичное наблюдение (не тест): документация Keycloak на дату протокола помечает Resource Indicators и CIMD как experimental. Следовательно, отдельно проверить стабильную конфигурацию и вариант с экспериментальными флагами; не приравнивать последние к поддерживаемой production-возможности. По остальным кандидатам характеристики не подтверждены; IAM-00 заполняет матрицу по документации именно выбранного релиза.

### 3.1. Правила допуска и честного сравнения

- Проверить доступность релиза, license/SPDX и условия коммерческого self-hosting, поддержку security updates, документацию, admin API, возможность воспроизводимого запуска.
- Фиксировать точную редакцию продукта, версию, image digest, edition, обязательные платные опции, режимы experimental/preview, срок поддержки, весь состав зависимостей и необходимый glue.
- Допустимы штатная настройка, поддерживаемые конфигурационные расширения/плагины и минимальные тестовые OAuth-клиенты, login/consent integration (без реализации OAuth-протокола), resource server и стандартный reverse proxy. Не допускать кастомный протокольный прокси, переписывающий resource/токены/issuer для симуляции совместимости, или обход обязательной проверки.
- Если компонент требует дополнительного identity provider, login/consent UI, worker или DB, сравнивать полный функциональный стек. Отдельно учитывать собственный интеграционный код, включая его размер, сложность и риски.
- Не отбрасывать кандидата только за более высокий ресурсный расход до измерения. При доказанном отсутствии обязательной возможности допускается отсеять из конкретного профиля с evidence; остальные профили сохраняются.
- Для глубокого прогона предложить 3–5 сильных кандидатов после открытого скрининга. Если пригодных больше, записать причины и порядок; непроверенный кандидат — NOT RUN, а не FAIL.

## 4. Канонический стенд

Один и тот же набор приложений и бизнес-политика для всех вариантов. Внутренние реализационные модели кандидатов могут отличаться.

- AS/IdP: тестируемый готовый продукт (или композиция).
- External IdP: локальный независимый тестовый OIDC provider с двумя issuer/subjects; затем реальный Google (отдельный этап).
- First-party web: BFF с HttpOnly/Secure cookie и CSRF-защитой; confidential client, PKCE. Native/CLI: public client, внешний браузер, зарегистрированный callback/loopback согласно применимому профилю; не встраивать secret в приложение.
- MCP client: сначала воспроизводимый клиент/Inspector с HTTP transport, потом настоящий ChatGPT и Codex. STDIO не засчитывать как OAuth HTTP MCP.
- RS-A: тестовый HTTP MCP с tools research_list / research_execute; синтетические данные и детерминированные ответы. RS-B: независимый ресурс для проверки audience; RS-A и RS-B — разные canonical resource URI.
- Внешняя тестовая прикладная БД: internal user_id и mapping (issuer, subject), tenants, memberships, owners, policy. Не подменяет хранилище IAM. Проверка прав на объект остаётся на resource server.
- Service client: confidential machine principal с отдельными scope/audience, не выдающий себя за пользователя.

Предлагаемый fixture D0: 2 tenants, 4 пользователя (включая одинаковый email при разных issuer/subject и разные роли), 2 независимых ресурса, 4 класса клиента, read/execute/admin scopes, принадлежащие разным пользователям объекты. ID и timestamps фиксировать. Разделять client identity, user identity и machine principal. Согласие на доступ к RS-A не распространяется на RS-B; выдача scope не означает право читать чужой объект.

Данные синтетические. Тестовый MCP не требует доступа к реальному research_exec, production или расходующим платный бюджет операциям. После успешной лабораторной проверки возможен отдельно согласованный smoke test с настоящим research_exec; он не должен быть условием оценки базового AS.

## 5. Обязательные сценарии и oracle

В IAM-00 разложить каждую строку на машиночитаемые cases: case_id, профиль, actor/client type, состояние, запрос, ожидаемый статус/инвариант, источник требования, severity, применимость, evidence. Точное HTTP/error значение определяется соответствующей спецификацией; где варианты допустимы, проверять инвариант. Не считать UI login или ответ /token достаточным доказательством доступа.

| ID | Профиль | Сценарий | Ожидаемый результат |
|---|---|---|---|
| O01 | P0 | Public client Code + PKCE S256 | код меняется на токен только корректным клиентом |
| O02 | P0 | Confidential client Code + PKCE и client auth | обе проверки соблюдены |
| O03 | P0 | Отсутствует/неверен verifier, downgrade на plain | отказ в небезопасном обмене в выбранном профиле |
| O04 | P0 | Повторное/параллельное погашение кода | не более одного успеха; безопасное состояние |
| O05 | P0 | Чужой client_id или неверный secret | отказ, без выпуска токена |
| O06 | P0 | Незарегистрированный redirect, подмена origin/path | отказ без redirect на недоверенный URI; допустимые loopback исключения отдельно |
| O07 | P0 | Подмена state/issuer, CSRF, mix-up | клиент отклоняет транзакцию; AS выполняет применимые требования |
| O08 | P0 | Implicit и password grant для новых клиентов | отключены/запрещены в конфигурации |
| O09 | P0 | Client Credentials с confidential/public | корректный machine principal / отказ public |
| O10 | P0 | Refresh, сужение и попытка расширения scope | новый допустимый токен; нет расширения grant |
| O11 | P0 | Повтор refresh после rotation или чужой ключ sender-constrained RT | replay отклонён; политика отзыва соблюдена |
| O12 | P0 | Одновременный refresh и потерянный ответ | документированное безопасное поведение, без расширения полномочий и необъяснимых состояний |
| O13 | P0/P4 | Истечение, отзыв grant/refresh, disable пользователя | больше нельзя обновить доступ; остаточный срок AT измерен |
| I01 | P1 | Первый и повторный вход через внешний OIDC | стабильная привязка internal user_id |
| I02 | P1 | Одинаковый email у разных identities, смена email | никакого автоматического takeover/merge; идентичность не меняется |
| I03 | P1 | Linking/unlinking второго провайдера | подтверждение контроля обеих identities; запрет lockout/takeover согласно политике |
| I04 | P1 | ID Token подпись, iss, aud, exp, nonce | корректный login; все негативные варианты отклонены |
| I05 | P1 | Сессия, logout, отзыв согласия, reset/disable | измеряемое прекращение сессии и выдачи новых токенов по политике |
| I06 | P1 | Public native callback / BFF session | корректный flow; нет утечки token/secret в URL или browser storage BFF |
| I07 | P1 | Admin API: clients, redirect URIs, users, scopes, roles | воспроизводимые изменения и разграниченный доступ |
| M01 | P2 | 401 + Protected Resource Metadata | клиент обнаруживает RS/AS; корректный canonical URI и scopes |
| M02 | P2 | RFC 8414 или OIDC discovery | issuer и endpoints согласованы; S256 объявлен |
| M03 | P2 | Pre-registration, CIMD, DCR (каждый отдельно) | допустимый зарегистрированный режим работает; неподдерживаемые не маскируются |
| M04 | P2 | resource в authorize/token/refresh по профилю | выданный токен связан с RS-A; invalid_target/отказ при недопустимом ресурсе |
| M05 | P2 | Смена resource при обмене/refresh на RS-B | отказ либо только явно разрешённое нормативное сужение; в fixture RS-B не был предоставлен |
| M06 | P2 | Токен RS-A предъявлен RS-B; Google AT/ID Token предъявлен RS-A | отказ во всех случаях, даже если subject совпадает |
| M07 | P2 | read tool с read scope, execute без execute scope | read работает, execute отклонён; step-up не обходит согласие |
| M08 | P2 | Нет токена, expired/invalid token, insufficient scope | правильный challenge/error по HTTP/MCP/OpenAI контракту |
| M09 | P2 | User A читает/запускает чужой объект или tenant | отказ; нет раскрытия чужих данных/идентификаторов |
| M10 | P2 | CIMD/DCR abuse, metadata SSRF, unsafe redirect | ограничения регистрации/исходящих адресов; нет доступа к internal targets, если функция включена |
| M11 | P2 | Недействительная подпись, неподходящий iss/aud/alg/kid | отказ; для opaque — inactive/неподходящие introspection properties |
| M12 | P2 | После смены ключей, stale JWKS, недоступен AS | известные допустимые токены по политике, неизвестный ключ/невозможность проверки — отказ |
| E01 | P3 | Реальный ChatGPT: первый connect/login, tool read, execute по согласию | успешное выполнение от правильного пользователя |
| E02 | P3 | ChatGPT: refresh/reconnect, deny consent, revoke, step-up | ожидаемые разрешения/отказы; повторный вход при необходимости |
| E03 | P3 | Реальный Codex: remote HTTP MCP login и tool call, refresh | зафиксированный end-to-end flow именно Codex |
| E04 | P3 | Google login внутри AS, затем DESZO token для MCP | Google-токены не передаются как DESZO API credentials |
| E05 | P3 | Переключение двух тестовых пользователей в реальных клиентах | нет смешения данных, сессий или grants |
| R01 | P4 | Перезапуск стека с данными и активными сессиями | сохранение требуемого состояния; задокументированные исключения |
| R02 | P4 | Backup/restore на чистом окружении | users/clients/config/keys восстанавливаются согласно политике, integrity check |
| R03 | P4 | Key rotation, обновление продукта и rollback/recovery | корректные переходы без обхода проверки токенов |
| R04 | P4 | DB/AS outage, сетевые ошибки, rate limits | безопасный отказ; измеренное восстановление |
| R05 | P4 | Проверка логов/метрик/аудита и админ-привилегий | нет bearer secrets/PII в артефактах, аудит выдачи/отзыва/админ-изменений |
| R06 | P4 | Экспорт/импорт пользователей/clients и migration feasibility | перечислить переносимые сущности, потери сессий/grants/паролей, lock-in |

Обязательные negative/security cases выполняются только на разрешённом лабораторном стенде; для динамического metadata fetch использовать mock DNS/HTTP targets без выхода в реальные внутренние сети. Для JWT тестировать только разрешённые алгоритмы и issuer-bound key discovery. Для opaque учитывать introspection, audience, expiry и кэш; не считать успешную introspection достаточной без resource policy. Не записывать сырые токены и auth codes в отчёты.

Зафиксировать требуемую модель отзыва до тестов: новые токены после revoke/disable запрещены; для уже выпущенного AT определить допустимую задержку отдельно для offline JWT и online opaque/introspection. Предлагаемый lab cap — 300 секунд остаточного доступа после отзыва (при корректно настроенном TTL/кэше), не заявленный production SLA. Если вариант не обеспечивает требуемую задержку, фиксировать FAIL для этой политики, а не ложное нарушение OAuth.

### 5.1. Реальные клиенты и внешние зависимости

При IAM-03 фиксировать версию Codex, дату/режим ChatGPT, transport, registration mode, redirect URIs, auth metadata, tool security declarations, фактические sanitized HTTP observations и ссылку на официальную документацию. Проверить каждый реально поддерживаемый client mode отдельно; не требовать DCR и CIMD одновременно. Если продукт поддерживает только допустимую статическую регистрацию, оценить удобство настройки и будущую публикацию.

Проверить требования OpenAI к публикации (в т.ч. manifest OAuth mode/endpoints, consent UX, identity verification, privacy/terms) документально; не считать технический OAuth PASS одобрением магазина. Не подавать заявку и не создавать платную инфраструктуру без отдельного разрешения. Доступ к Google, реальному ChatGPT/Codex, публичный HTTPS и тестовые аккаунты — возможные предусловия, при отсутствии BLOCKED / NOT RUN. Использовать только выделенные тестовые credentials вне Git; не отключать TLS ради удобства. Симулятор не заменяет реального клиента. Закрыть временный публичный доступ после теста.

## 6. Методика эксплуатации и производительности

Измерять только конфигурации, прошедшие применимые обязательные проверки. Для базовой диагностики допустимы отдельные результаты неполных стеков, но не в общем рейтинге.

Предлагаемый локальный бюджет на полный стек: 4 vCPU / 4 GiB RAM, 20 GiB disk quota/планируемого места с запасом; при невозможности согласовать меньший общий лимит до freeze. Генератор нагрузки на отдельном лимите, вне метрик полного IAM. Проверять свободное место до каждого запуска; остановить тест до исчерпания диска. Windows Docker Desktop/WSL2: named volumes для БД, фиксировать VHDX и доступный диск, bounded logs, отдельный compose project, удалять только ресурсы эксперимента; не выполнять глобальный prune. Все stack images/digests, config, DB versions, container limits, host/OS, filesystem, clocks, network/TLS и версии harness сохранить. Один кандидат за раз, одинаковая машина и workload; SaaS измерять отдельно.

D1: 1000 и 10000 синтетических пользователей, 10 tenants, 20 OAuth clients, 3 ресурса; при достаточном бюджете 100000 пользователей отдельным прогоном. Детерминированные seeds и одинаковые logical counts; не сравнивать разные политики password hashing, MFA, token TTL, scopes или audit retention без явного обозначения различий. D2: сценарии recovery и ротации с одинаковым набором данных и заранее известным oracle.

| Workload | Параметры | Метрики |
|---|---|---|
| W01 | cold start / readiness, warm idle 5 min | время, полный RSS/cgroup memory, CPU, disk и контейнеры |
| W02 | Authorization Code + PKCE, local test identity; concurrency 1/10/50 | p50/p95/p99, successful flows/s, errors; внешнее UI ожидание отдельно |
| W03 | refresh, 1/10/50 concurrent clients; независимые grants | latency/throughput, error rates, rotation correctness |
| W04 | client credentials, 1/10/50 concurrency | latency, throughput, resource scope |
| W05 | RS token validation, 100/500 requests/s или saturation sweep | p95/p99, CPU, memory, validation method/cache, errors |
| W06 | admin bulk user/client create и read | latency, DB growth, API limits |
| W07 | 30 min steady mixed load | memory/CPU peaks, DB/WAL/log growth, leak indicators, error rates |
| W08 | restart / backup / restore / upgrade | recovery time, integrity, downtime, residual sessions/tokens |
| W09 | remote real client login | фактическая latency/UX с оговоркой о внешней сети, не сравнивать с local W02 |

Для локальных W02–W06: warmup 60 секунд, не менее 3 независимых повторов по 180 секунд на конфигурацию, фиксировать число samples, latency distribution, errors, timeout, achieved RPS; при малом числе samples пометить p99 ненадёжным. Считать end-to-end success только после валидного RS response, не выбрасывать ошибки из знаменателя. Для saturation определить заранее критерий прекращения: превышение бюджета, OOM, растущий backlog, недопустимый error rate. Не имитировать пользовательское время ввода пароля; W02 автоматизировать только синтетические аккаунты. Предварительные ориентиры local smoke: 10 concurrent clients, p95 token exchange/refresh до 500 ms, p95 RS validation до 100 ms, errors < 1% для корректных запросов; оценивать как предложенные lab targets, а не SLA. Производительность не компенсирует нарушения изоляции и безопасности.

Операционные показатели: число сервисов/БД, настройка TLS, ручные шаги и человеко-минуты от чистого хоста до первого защищённого вызова, footprint образов/данных/backup, процедуры обновления/rollback/secret rotation, audit, security advisories и время реакции, admin automation, HA/DR capability. Для оценки сложности учитывать поддерживаемые и самописные части отдельно.

TCO (месяц и год): лицензия/план, серверы, хранилище и backup, сеть, обязательные внешние сервисы, труд на первичную установку и обслуживание. Сценарии 1k/10k/100k MAU и отдельно 100/1000 service clients с явной моделью запросов и региона. Отмечать валюту, дату цен, лимиты плана, commercial terms, надбавки за MFA/SSO/API/organizations/MAU, неизвестные цены как UNKNOWN. Не делать платные закупки, не подменять MAU количеством зарегистрированных пользователей.

## 7. Вердикты и правила выбора

Для каждого кандидата и case: PASS / FAIL / NOT RUN / BLOCKED / N/A. N/A — только с обоснованием применимости; NOT RUN и BLOCKED не включать в процент успешно проверенных обязательных cases как PASS. Статус возможности отдельно: DOCUMENTED / MEASURED / UNSUPPORTED / UNKNOWN, и maturity STABLE / PREVIEW / EXPERIMENTAL / UNKNOWN. Результат официальной conformance suite фиксировать отдельно от авторского harness.

Hard gates:
- G0: легальная и воспроизводимая поставка требуемой редакции; для self-hosted нет обязательной неподдерживаемой самописной реализации AS.
- G1: все применимые обязательные P0 security cases пройдены; ни одного подтверждённого обхода client/redirect/PKCE/token isolation.
- G2: для IAM — P1 identity/session isolation и admin API; для MCP — P2 mandatory discovery, resource binding, client mode, scopes, отказ чужим токенам; не смешивать эти профили.
- G3: для заявления реальной совместимости — P3 соответствующего клиента (ChatGPT, Codex, Google) фактически пройден, не просто поддержан документацией.
- G4: эксплуатационные обязательные проверки (в т.ч. restore, audit, upgrade path, configured revocation) и отсутствие известных незакрытых критических рисков в проверенной конфигурации. Для production-ready shortlist критически необходимые experimental-функции — ограничение: CONDITIONAL GO, пока не подтверждена приемлемость риска отдельным решением.

Критический security FAIL блокирует GO в соответствующем профиле. При неполной проверке — CONDITIONAL GO только для следующего лабораторного этапа с перечислением блокеров; никогда не называть продукт production-approved. GO означает рекомендацию к отдельному архитектурному решению, не само решение. Если ни один готовый вариант не проходит, результат NO GO или дальнейший поиск готовых решений; собственная реализация не возвращается в scope автоматически.

После hard gates предложить прозрачную сравнительную матрицу: совместимость и зрелость 30%, безопасность/lifecycle 25%, эксплуатация/потребление 20%, стоимость/лицензия 15%, переносимость/интеграция 10%. Вес и рубрики 0–5 заморозить в IAM-00 до измерений; не ранжировать кандидатов с отсутствующими обязательными данными. Показать исходные метрики, non-scored gaps и sensitivity к изменению весов (например, ±10 п.п. с нормализацией). Если лидер меняется при разумных весах, дать условный shortlist, не фиктивного победителя. Отдельно ответить «MCP-first» и «общая IAM», плюс рекомендованный состав готовых компонентов.

## 8. Этапы и выходные артефакты

| Этап | Содержание | Условие завершения / будущий отчёт |
|---|---|---|
| IAM-00 | Инвентаризация рынка (официальные docs/releases/licenses/security history), AS/RS/client normative matrix, screening, freeze fixtures/oracle/budget | reports/IAM-00.md, candidate matrix, profile/version manifest, независимое ревью; никакого кода IAM |
| IAM-01 | Локальные готовые стеки и общий OAuth/OIDC harness | reports/IAM-01.md, sanitized evidence, P0/P1 verdicts |
| IAM-02 | HTTP MCP resource server fixture, одинаковые инструменты, P2 tests | reports/IAM-02.md, матрица client modes и negative results |
| IAM-03 | Реальные ChatGPT/Codex/Google, отдельный согласованный smoke research_exec при готовности | reports/IAM-03.md, P3 evidence, известные внешние блокеры |
| IAM-04 | Load, recovery, upgrades, операционные риски | reports/IAM-04.md, raw sanitized metrics, configs, команды |
| IAM-05 | TCO, сравнение, независимый rerun ключевых кейсов, заключение | reports/IAM-05.md, итоговый REPORT.md, shortlist и ограничения |

Предлагаемые будущие каталоги: fixtures/, harness/, candidates/, runs/, reports/. Создавать по мере выполнения; не добавлять пустые заглушки или фиктивные отчёты сейчас. Машиночитаемый run manifest: run_id, protocol revision/hash, profile, candidate/version/edition/digest, stack config hash, commit, fixture/oracle hash, host/budget, timestamps UTC, command, case verdict, evidence hash/path, deviations, redaction manifest, tool/client versions, cost. Никаких secrets, cookies, OAuth codes, raw tokens, PII, private keys, чужих аккаунтов, тяжёлых volumes или production data в Git. При фиксации доказательств применять редактирование до записи; независимое воспроизведение на новых test credentials.

Отдельный рецензент проверяет normative matrix, fixture/oracle, отсутствующие проверки, допустимые отклонения, честность затрат и повторяет минимум один позитивный/негативный flow каждого принятого профиля для каждого финалиста, в том числе cross-resource/cross-tenant rejection и key lifecycle. Без независимого rerun итог обозначать exploratory.

## 9. Граница текущего задания

Разрешено только составление протокола и регистрация EXP-002. Ни установка продуктов, ни тесты, ни реализация harness, ни создание облачной инфраструктуры не выполнены. Все кандидаты и гипотезы открыты; все этапы NOT RUN. Следующее задание, если будет согласовано, — IAM-00 (исследование готовых решений и freeze нормативного профиля), не разработка собственного OAuth Server.
