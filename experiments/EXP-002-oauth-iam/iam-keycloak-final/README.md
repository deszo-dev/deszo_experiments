# Воспроизведение IAM-KEYCLOAK-FINAL

**K0 · 2026-12-15 · EXPLORATORY / REVIEW PENDING.** [Задание](../reports/IAM-KEYCLOAK-FINAL-plan.md) завершено по условию досрочной остановки. Варианты K-STABLE и K-EXPERIMENTAL получили [NO GO](../reports/IAM-KEYCLOAK-FINAL.md). [Исходная матрица](../reports/IAM-KEYCLOAK-FINAL.csv) отделяет исторические результаты от этого этапа. Для проверки достаточна полная копия репозитория с исходными историческими данными.

## Автономная сверка

Команды выполняются из `experiments/EXP-002-oauth-iam`. Требуется Python 3.11+ со стандартной библиотекой. Сеть, зависимости MCP, Docker и учётные данные не требуются.

```powershell
python -B iam-keycloak-final/verify.py
```

Скрипт читает [профиль](profile.json), [источники](sources.json), [запись проверки образов](images.json) и проверяет следующее.

- Git blob и SHA-256 29 входных файлов. Для рабочей копии на Windows перед расчётом хеша CRLF нормализуется в LF.
- Точное наследование policy, rules и source_policy 0.1.5, разделение конфигураций и остановку до запуска.
- Согласованность записанных идентификаторов образов и сравнений JAR. Автономный режим не извлекает пакеты из образа повторно.
- Две матрицы по 23 P0, 7 P1 и 22 P2 без дублей, источник каждой прежней оценки, отсутствие вымышленных run_id, ссылки на [основания](SCREENING.md) и диапазоны строк в реестре.

Для повторной проверки исходных байтов тега передайте локальную Git-копию Keycloak. Подходит bare-репозиторий. Следующая первая команда нужна только при отсутствии такой копии и читает публичный репозиторий проекта. Для уже существующей копии укажите её путь во второй команде.

```powershell
git clone --bare --depth 1 --single-branch --branch 26.8.2 https://github.com/keycloak/keycloak.git "$env:TEMP/iam-kcf-review.git"
python -B iam-keycloak-final/verify.py --upstream "$env:TEMP/iam-kcf-review.git"
```

Сверяются commit `e514445f9dcdabc5bdcf67cab56c1e49655de067`, tree, все 39 файлов и границы цитируемых строк. Флаг не выполняет загрузок. Изменение тега или локального файла требует расследования расхождения. Не обновляйте хеши автоматически.

## Как проверить выводы K0

1. [Сопоставьте SSO и client session](SCREENING.md#instances). Используйте мысленный контроль X и Y одной тройки issuer, subject, client в общей SSO. Проследите ключ карты, повторное использование сессии, отдельный ключ ротации в RT и источник sid в AT.
2. [Сравните API](SCREENING.md#status). Проверьте, что видят RS и ограниченный сервис, как выбирается объект при удалении consent, завершении сессии и отзыве токена. Для пересмотра R16/R19 нужен штатный путь от AT к текущим правам X и подтверждённому отзыву X с сохранением Y. Отдельно проверьте, что переавторизация не оживляет X.
3. [Проследите путь resource](SCREENING.md#resources) от признака включения функции через authorize, код, token и refresh до aud. Сопоставьте согласие только на A с единым согласием на A+B. Сохранение одной строки не выражает выбор любой из двух целей. Различайте дефект контракта и неизвестный фактический ответ AS.
4. Проверьте отдельно [rotation](SCREENING.md#rotation), [абсолютный предел](SCREENING.md#time), [варианты callback](SCREENING.md#callback) и [профиль клиента](SCREENING.md#clients). Статическое чтение не закрывает проверку на стенде. Укажите найденные контрпримеры с точным поставщиком, версией, управляемой настройкой и первичным источником.

## Повтор проверки поставки

Необязательная проверка обращается только к публичным реестрам документации и поставки. Образам не передаётся управление. Для каждого из трёх компонентов в `images.json` сравните исходный lock и текущую метку. Считывайте байты через subprocess, чтобы перенаправление PowerShell не изменило кодировку JSON.

```powershell
@'
import hashlib, json, pathlib, subprocess
lock = json.loads(pathlib.Path("iam-keycloak-final/images.json").read_bytes())
for key, image in lock["images"].items():
    repo, manifest = image["image"].split("@")
    for ref, digest in [(repo + "@" + image["index"], image["index"]),
                        (image["image"], manifest), (image["tag"], image["tag_digest"])]:
        data = subprocess.check_output(["docker", "--context", "desktop-linux",
                    "buildx", "imagetools", "inspect", "--raw", ref])
        doc = json.loads(data)
        if "sha256:" + hashlib.sha256(data).hexdigest() != digest:
            raise SystemExit("Digest changed: " + ref)
        if digest == manifest:
            if doc["config"]["digest"] != image["config_digest"]:
                raise SystemExit("Config mismatch: " + key)
        else:
            matches = [m["digest"] for m in doc["manifests"]
                       if m["platform"]["os"] == "linux" and m["platform"]["architecture"] == "amd64"]
            if matches != [manifest]:
                raise SystemExit("Platform mismatch: " + key)
    print(key, manifest)
'@ | python -B -
```

Метки изменяемы, особенно `caddy:2-alpine`. При расхождении текущей метки сохраните замечание и сравните **исходные** index и manifest по digest. Новая поставка не наследует выводы автоматически.

Для независимой сверки локального образа используйте только уже доступный manifest, без запуска контейнера. Файл архива создаётся во временном каталоге под уникальным именем. Предварительно проверьте место. Удалите только свой файл после проверки.

```powershell
$record = Get-Content -Raw -LiteralPath iam-keycloak-final/images.json | ConvertFrom-Json
$archive = Join-Path ([System.IO.Path]::GetTempPath()) ("iam-kcf-" + [guid]::NewGuid() + ".tar")
docker --context desktop-linux image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}}' $record.images.A1.image
docker --context desktop-linux image save --output $archive $record.images.A1.image
```

- В слоях архива проверьте пути из `jdk` и `modules.*.path`. Сравните SHA-256 байтов файла JVM release и каждого JAR. Воспроизводя извлечение, учитывайте порядок слоёв и возможные замены файлов. В этой проверке слои читались потоком, архив не сохранялся.
- Для каждой записи `modules` сравните бинарный JAR с файлом Maven по `url`, архив исходников с `sources.sha256`. Для каждого Java-файла тега под `sources.git_module` сравните исходные байты Git с одноимённой записью архива без префикса модуля. Контрольный результат — 2 932 совпадения, одно дополнительное имя в архиве services.
- [Реестр](sources.json) хранит URL первоисточников, разделы, дату и хеши полученных байтов. Раздел advisories содержит endpoint, параметры фильтрации по пакету, дату наблюдения, число записей и признак продолжения выдачи. Публикации, HTML и результаты фильтра меняются. Их текущие хеши не обязаны совпадать со снимком. Содержимое ответов не сохраняется.

## Границы и очистка

Два варианта остановлены по §2 задания. Профиль содержит **проект** параметров realm и клиентов. Настройки не применялись. K1–K5, внешний IAM-03 и production не запускались. Нет команд запуска D0, новых контейнеров, томов, удостоверяющего центра, секретов или каталогов runs. Offline-проверка ничего не создаёт. Для повторной сверки удаляется только свой временный архив и, если создана специально, своя копия тега. Общие образы, тома и окружение других экспериментов сохраняются.

Если владелец изменит условия, потребуется отдельное решение с новой фиксацией входов. Для возможного D0 остаются исходные ограничения в [профиле](profile.json) и [протоколе](../PROTOCOL.md), включая 4 vCPU, 4 GiB RAM, 20 GiB диска на стек, проверку запаса, loopback TLS и отсутствие реальных данных. Проверка документов не заменяет независимого ревью.
