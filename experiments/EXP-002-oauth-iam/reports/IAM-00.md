# IAM-00 — исследование готовых OAuth 2.1 / IAM решений

**Дата:** 2026-12-14. **Авторский результат:** DOCUMENTARY SCREENING DONE / FREEZE CANDIDATE / REVIEW PENDING. **Вердикт:** CONDITIONAL GO для подготовки IAM-01 после закрытия условий ниже; не PASS совместимости, не production-выбор. Все runtime tests NOT RUN. Собственный Authorization Server вне scope.

## 1. Результат

Изучены 8 исходных кандидатов и 3 дополнительных готовых продукта с MCP-ориентированным функционалом; ещё 7 проверены на уровне discovery. Документация и релизы не равны тестам. Релизы ниже — latest stable, возвращённый проверенными источниками на дату исследования (FusionAuth по vendor release notes). Не путать live docs и конкретный релиз. Лицензии tagged source проверены для 10 продуктов; коммерческие условия, edition features и полный security audit ещё не закрыты.

**Предлагаемая пятёрка для прогона:** Logto, Rauthy, Casdoor, Keycloak, AuthPlane (условный специализированный пятый). Это не рейтинг производительности. Цель — проверить три наиболее обещающих интегрированных AS, зрелый контроль и отдельный MCP-first AS. Если A9 не проходит G0, заменить на A10 после документального допуска, не менять AS самостоятельно.

| Кандидат | Версия / релиз | Лицензия | RFC8707 / CIMD | Решение |
|---|---|---|---|---|
| A1 Keycloak | [26.8.2](https://github.com/keycloak/keycloak/releases/tag/26.8.2) / 2026-11-05 | Apache-2.0 | DOCUMENTED / EXPERIMENTAL; DOCUMENTED / EXPERIMENTAL | SHORTLIST |
| A2 Ory Hydra + Kratos OSS | [v26.2.0 + v26.2.0](https://github.com/ory/hydra/releases/tag/v26.2.0) / 2026-03-20 | Apache-2.0 (Hydra/Kratos core) | UNKNOWN for pinned OSS edition; managed docs DOCUMENTED; UNKNOWN for pinned OSS edition; paid managed documented | RESERVE |
| A3 ZITADEL | [v4.22.0](https://github.com/zitadel/zitadel/releases/tag/v4.22.0) / 2026-12-09 | AGPL-3.0 (tagged source; review commercial terms) | UNSUPPORTED for documented DCR flow: resource ignored, aud not narrowed; static flow UNKNOWN; UNKNOWN | RESERVE IAM / EXCLUDE DOCUMENTED DCR ARM FROM P2 |
| A4 authentik | [2026.11.0](https://github.com/goauthentik/authentik/releases/tag/version/2026.11.0) / 2026-12-03 | MIT core; separate enterprise license; docs CC-BY-SA | UNKNOWN; UNKNOWN | RESERVE |
| A5 Logto OSS | [v1.47.0](https://github.com/logto-io/logto/releases/tag/v1.47.0) / 2026-12-07 | MPL-2.0 core; self-host Pro entitlements separate | DOCUMENTED; self-host guide; exact edition/tag verification needed; DOCUMENTED public dynamic apps; refresh documented since 1.44; private_key_jwt UNKNOWN | SHORTLIST |
| A6 Rauthy | [v0.38.3](https://github.com/sebadob/rauthy/releases/tag/v0.38.3) / 2026-12-11 | Apache-2.0 | DOCUMENTED; inspect allowed resource policy; DOCUMENTED; auth methods exact version UNKNOWN | SHORTLIST |
| A7 Casdoor | [v4.37.0](https://github.com/casdoor/casdoor/releases/tag/v4.37.0) / 2026-12-12 | Apache-2.0 | DOCUMENTED in dedicated MCP docs; exact release verification needed; DOCUMENTED URL clients; globally shared registration semantics require tenant checks | SHORTLIST |
| A8 FusionAuth | [1.72.0](https://fusionauth.io/docs/release-notes) / 2026-12-08 | Proprietary distribution; Community/Enterprise terms; commercial terms not verified | DOCUMENTED in MCP guide; free edition availability UNKNOWN; DOCUMENTED; Enterprise required | RESERVE PAID / STATIC ARM UNKNOWN |
| A9 AuthPlane | [v0.2.4](https://github.com/AuthPlane/authserver/releases/tag/v0.2.4) / 2026-11-20 | AGPL-3.0 (tagged source) | DOCUMENTED vendor MCP claim; independent verification needed; DOCUMENTED vendor claim; enabled by default | SHORTLIST CONDITIONAL SPECIALIST |
| A10 Authorizer | [2.5.2](https://github.com/authorizerdev/authorizer/releases/tag/2.5.2) / 2026-12-07 | Apache-2.0 core | DOCUMENTED generic AS claim; external RS not verified; DOCUMENTED public clients | RESERVE SPECIALIST |
| A11 QAuth | [v0.2.11](https://github.com/qauth-labs/qauth/releases/tag/v0.2.11) / 2026-12-11 | Apache-2.0 core | DOCUMENTED vendor claim; DOCUMENTED vendor claim | RESERVE SPECIALIST |

Полная матрица с DCR, P0/P1, составом стека, ограничениями, версиями, точными LICENSE blob IDs и ссылками: [CANDIDATES.json](../iam-00/CANDIDATES.json). Никакие значения DOCUMENTED не означают MEASURED.

## 2. Почему shortlist именно такой

### A5 Logto — первая проверка интегрированного IAM
[Dynamic applications](https://docs.logto.io/integrate-logto/third-party-applications/dynamic-apps), [third-party AI MCP](https://docs.logto.io/use-cases/ai/mcp-server-enable-third-party-ai-agent-access) описывают CIMD, ресурс и согласие; [cloud MCP](https://docs.logto.io/logto-cloud/logto-mcp-server) показывает связку с ChatGPT/Codex для облака, не доказывает OSS. Dynamic apps появились в 1.43; refresh documented в 1.44. Проверить бесплатный self-host v1.47.0, audience и refresh, SSRF guard, общий максимум scopes и redirect policy. Pro-функции не включать без согласования. Node + PostgreSQL — ожидаемый состав, не измеренный ресурсный расход.

### A6 Rauthy — проверка компактного IAM
[Rauthy config](https://sebadob.github.io/rauthy/config/config.html) и [release history](https://github.com/sebadob/rauthy/releases) описывают CIMD, DCR и Resource Indicators. Rust и embedded Hiqlite/SQLite/Raft снижают предполагаемое число внешних компонентов, но не доказывают малую память. В документации allowed resources для ephemeral clients требуют проверки приоритета между fallback и документом клиента. Не включать danger flags. Обязательны тесты подмены ресурса, SSRF, replay и linking. Релизы 0.36.1/0.37.1 исправляли refresh binding/CIMD SSRF, 0.38.0 меняет storage migration; 0.38.3 security fix DoS. Отдельно проверить backup/restore и поддержку версии.

### A7 Casdoor — широкая готовая IAM
[Dedicated MCP overview](https://casdoor.ai/docs/mcp-auth/overview/) и [integration](https://casdoor.ai/docs/mcp-auth/third-party-integration/) прямо заявляют RFC8707, CIMD и DCR; [DCR](https://casdoor.ai/docs/application/dynamic-client-registration/). Нужна проверка именно v4.37.0, поскольку docs mutable. CIMD URL client имеет общую семантику регистрации между организациями: проверять issuer/subject/tenant isolation, resource binding на refresh и consent. Настроить строгий профиль без legacy grants. Релиз содержит исправления SAML logout validation/auth_time; это сигнал работы над безопасностью, не доказательство отсутствия уязвимостей.

### A1 Keycloak — контроль зрелого IAM, две ветви
[Official MCP guide](https://www.keycloak.org/securing-apps/mcp-authz-server) маркирует Resource Indicators и CIMD experimental. A1-stable проверяет P0/P1, обычный audience mapper не считается полноценным RFC8707. A1-preview — отдельная P2-конфигурация с documented features `resource-indicators,cimd`. Не объединять метрики. Если MCP зависит от preview, возможен только conditional recommendation, не production GO. Релиз 26.8.2 содержит security fixes, включая account linking и DCR/offline logout. Состав: Keycloak + PostgreSQL, proxy.

### A9 AuthPlane — проверка архитектуры «готовый MCP AS + IdP»
[Repository](https://github.com/AuthPlane/authserver) и [vendor](https://www.authplane.ai/) описывают self-hosted MCP-oriented OAuth AS с federation, CIMD и resource enforcement. v0.2.4 — security release, устраняющий DoS; pre-1.0, неизвестны независимый аудит и полноценная общая IAM. Проверять как компонент с готовым IdP (для воспроизводимого сравнения предпочтительно тот же локальный IdP, который используется как upstream fixture; в эксплуатационных метриках включать его целиком). Не подменять отсутствующий login/consent или token issuance своей реализацией. Если не удаётся установить поддерживаемый состав, G0 BLOCKED.

## 3. Резерв и ограничения

- ZITADEL: [DCR guide](https://zitadel.com/docs/guides/integrate/dynamic-client-registration) прямо указывает, что `resource` принимается, но игнорируется при DCR, aud не сужается до запрошенного ресурса. Именно этот arm не проходит документальный screening P2. Статический режим и общая IAM остаются в резерве; не общий FAIL продукта.
- Ory: Hydra без Kratos/login/consent не полноценная IAM. [Managed MCP guide](https://www.ory.com/docs/guides/mcp/hydra-oauth) нельзя переносить на OSS. OSS release API v26.2.0 и enterprise release v26.4.28 от 08.12 не одинаковы; [self-host install](https://www.ory.com/docs/hydra/self-hosted/install), [open source editions](https://www.ory.com/open-source). У Kratos UI node наблюдался v0.14.1 от 2024-08-14; не доказана готовая поддерживаемая композиция текущих версий. Reserve до подтверждения OSS capability/security lifecycle.
- authentik: полноценный IdP, [OAuth provider](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/) и [DCR](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/dynamic-client-registration/). Документированная DCR требует предварительного bearer/user authorization, а RFC8707/CIMD на целевой версии не подтверждены. Не считать обычный статический OIDC проваленным.
- FusionAuth: [MCP guide](https://fusionauth.io/docs/authentication/oauth/mcp-clients-claude-chatgpt) и [client registration](https://mta-sts.fusionauth.io/docs/lifecycle/authenticate-users/oauth/client-registration) описывают CIMD с Enterprise entitlement, DCR отсутствует. Возможность Community static не закрыта. Коммерческий вариант не приобретался. У CIMD-клиентов отдельные ограничения. 
- Authorizer: [MCP](https://docs.authorizer.dev/core/mcp/) и [client registry](https://docs.authorizer.dev/core/client-registry/) — серьёзный запасной MCP-first; публичные CIMD/DCR документированы (выключены по умолчанию). Admin-created interactive client ограничен boot-seeded режимом, service accounts отдельно; собственный vendor MCP example не доказывает внешнюю RS. Security release 2.5.2 и GHSA-x74r-v2fv-4cg6 требуют regression cases.
- QAuth: [repo](https://github.com/qauth-labs/qauth) заявляет MCP, CIMD, resource and rotation; v0.2.11 pre-1.0, независимый аудит/сертификация в планах, release note SDK staged. Резерв, не отрицательный результат.

Второй круг discovery (версии и ссылки в SOURCES.json): Supabase Auth (v2.199.0) — [готовый OAuth сервер](https://supabase.com/docs/guides/self-hosting/self-hosted-oauth-server), но интеграция страницы consent и RFC8707/CIMD не проверены; Dex (federation), Authelia, Kanidm, Pocket ID, Janssen, WSO2 — обнаружены релизы, недостаточно сопоставимых доказательств P2/общего P1 и full stack, не приоритет первого ограниченного прогона. Не объявлять неподдержку. SDK/frameworks и AS libraries не готовые решения, исключены. SaaS Auth0, Stytch, WorkOS, Clerk — отдельная будущая группа, без закупок; не ранжировать против локальных по RAM. Поиск не исчерпывающий.

## 4. Нормативный вывод и тестируемый контракт

См. [PROFILE.md](../iam-00/PROFILE.md): 16 групп требований AS / RS / client; источники S1–S10. OAuth 2.1 draft-18 остаётся draft; MCP 2026-07-28 ссылается на OAuth draft-13 и CIMD draft-00. Новые документы не заменяют старые ссылки автоматически. Существенная разница: MCP требует rotation публичных RT, а общий профиль допускает sender-constraint; для MCP rotation обязательна. CIMD — SHOULD, DCR — MAY, pre-registration допустима; реальное поведение ChatGPT/Codex проверяется отдельно. AS discovery и protected-resource metadata — разные endpoints и ответственности. Не требовать JWT, если opaque introspection даёт нужные свойства.

D0 и oracle: [D0.json](../iam-00/D0.json), [CASES.json](../iam-00/CASES.json). 63 атомарных/параметризованных cases, покрывающих все 43 строковых IDs исходного протокола; дополнительные проверки issuer, draft-18 token endpoint compatibility, CIMD metadata и rotation. Каждый case содержит actor, precondition, request, expected invariant, requirements, severity, applicability, статус/evidence. Все NOT RUN. Оракул фиксирует негативные результаты без использования реальных аккаунтов. PROFILE содержит budget, rubric и thresholds; не считать фиксацию окончательно принятой до ревью.

## 5. Источники, воспроизводимость и ограничения

[SOURCES.json](../iam-00/SOURCES.json) содержит URL и дату получения, версии, LICENSE blob SHA; три страницы MCP исходного текста закреплены наблюдёнными Git blob SHA. [MANIFEST.json](../iam-00/MANIFEST.json) закрепляет точные blob SHA локальных артефактов и родительского PROTOCOL. Это **не** SHA256 исходных веб-страниц. Локальная загрузка raw bytes через сеть не удалась (DNS/network restriction), потому raw_sha256=null; OCI manifest digests не получены и не выдуманы. Live docs могут быть новее выбранного tag. Лицензии core не покрывают автоматически все зависимости и enterprise features. Security history — выборочные release notes/документация, не exhaustive CVE audit и не заключение юриста.

## 6. Условия закрытия IAM-00 / допуск к IAM-01

| Gate | Статус | Условие |
|---|---|---|
| Official docs, release and license screening | AUTHOR DONE WITH GAPS | exact-tag feature/edition/terms confirmation, security advisories per finalist |
| Normative matrix and version reconciliation | AUTHOR DONE | independent review, especially MCP rotation and CIMD version drift |
| D0, oracle, budget, rubric | FREEZE CANDIDATE | reviewer verifies fixtures/case applicability; deviations versioned |
| Raw source snapshots/hashes and OCI digests | BLOCKED / NOT ACQUIRED | capture standards/doc snapshots and exact image/platform digests; record exceptions and review if immutable source unavailable |
| G0 deployment eligibility | NOT RUN | ready stacks, exact edition/images/licenses, common budget and safe defaults; AuthPlane upstream composition must be supported |
| Independent review | PENDING | separate reviewer approval; no self-approval |
| Runtime P0/P1/P2/P3/P4 | NOT RUN | IAM-01 onward; no compatibility PASS |

Proposed next authorized stage only after review: IAM-01 local harness with A5/A6/A7/A1-stable, and A9 if G0 established. A1-preview P2 and A9 P2-specific work in IAM-02; no deployment now. Before any live execution confirm immutable images/digests and advisories and close documentary gaps or record explicit reviewed deviations. Use five-product shortlist as scope cap, not an automatic winner. P1 and P2 can lead to different decisions. No own AS, no paid actions, no publishing.
