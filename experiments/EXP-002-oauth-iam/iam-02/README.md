# Как повторить IAM-01R и IAM-02

Выполняйте команды из каталога EXP-002 в PowerShell. Для проверки сохранённых данных Docker не нужен. Нужны Git, Python 3.11 и зависимости из [закреплённого списка](../harness/requirements.txt). На машине автора использовался временный venv за пределами репозитория.

```powershell
$venv = Join-Path ([System.IO.Path]::GetTempPath()) ("exp002-" + [guid]::NewGuid())
py -3.11 -m venv $venv
$python = Join-Path $venv 'Scripts\python.exe'
& $python -m pip install -r harness/requirements.txt
& $python iam-01/verify.py
& $python iam-01/review.py
& $python iam-01/audit.py
& $python iam-02/qa/test_policy.py
& $python iam-02/qa/evidence.py
```

Верификатор сопоставляет 150 строк IAM-01 с архивом, проверяет дату и порядок запусков, закреплённые образы, лимиты, набор сценариев и контрольные суммы. Повторно строит CSV в памяти и сверяет побайтно после приведения переводов строк к LF. Для проверки одной исходной матрицы используйте `--baseline`. Тесты из `qa/test_policy.py` не обращаются к сети. Они не оценивают продукт.

## Новый локальный прогон

Используйте [профиль 0.1.2](../iam-01r/profile.json), [исходный D0](../iam-00/D0.json) и [дополнение](../iam-01/profile.json). Исходники должны соответствовать коммиту стенда из [индекса](../reports/IAM-02-runs.json). Если обновить код перед повтором, получится новая серия. Запуски сохраняют только собственные наблюдения.

Нужны Windows, локальный Docker Desktop с WSL2, контекст `desktop-linux`, linux/amd64, минимум 4 CPU, 6 GiB RAM для Docker, 24 GiB на диске VHDX, свободная подсеть `172.30.231.0/28` и свободные порты 443, 8765–8766 и 19443–19445 на loopback. VPS, туннели и аккаунты сторонних сервисов не используются. До испытаний установите Chromium и загрузите недостающие [образы](../iam-01/images.json) по digest из официальных реестров. Если они уже есть, доступ к реестрам не требуется.

```powershell
& $python -m playwright install chromium
$locked = Get-Content -LiteralPath iam-01/images.json -Raw | ConvertFrom-Json
foreach ($key in 'A1','A5','A6','db','proxy') {
    $ref = $locked.$key.image
    docker --context desktop-linux image inspect $ref --format '{{.Id}}' 2>$null
    if ($LASTEXITCODE -ne 0) {
        docker --context desktop-linux pull --platform linux/amd64 $ref
        if ($LASTEXITCODE -ne 0) { throw "Image unavailable $key" }
    }
}
foreach ($arm in 'A1','A5','A6','A1x') {
    & $python -u iam-02/experiment.py $arm
    if ($LASTEXITCODE -ne 0) { throw "Incomplete run $arm" }
}
```

Каждый процесс создаёт одно окружение с собственными тестовыми паролями, CA и ключами. У серверов A и B разные имена, адресаты и кэши JWKS. Процесс и TLS-листенер на 443 общие. Упрощённый клиент использует синхронный POST с JSON, без SSE, фоновых задач и подключения внешних агентов. Клиентское приложение и проверка JWT реализованы в стенде. Токены выдаёт исследуемый провайдер. Сетевые запросы Python разрешены только к локальным адресам. Для браузера используются локальные адреса и привязка к публичному ключу тестового сертификата. Caddy публикует AS только на 127.0.0.1 и обслуживает локальный документ клиента внутри сети Compose.

Кандидат вместе с БД и шлюзом ограничен 4 vCPU и 4 GiB. Отдельный IdP на Keycloak имеет лимиты 1,35 vCPU и 1580 MiB. В обеих ролях Keycloak запускается с `-XX:TieredStopAtLevel=1`. Эта серия не измеряет производительность. Фактическое ожидание истечения AT занимает около пяти минут, дополнительно требуется время на старт, авторизацию и окна допустимого обновления. Ускорение системных часов не используется.

В `runs/iamr-*/` остаются только `cases.json` и `manifest.json`. Манифест ссылается на хэши исходной конфигурации и генераторов. Развёрнутая конфигурация с одноразовыми секретами в Git не попадает. Состояние `EXECUTED` означает завершение процесса измерения. Внутри одного запуска возможны FAIL, BLOCKED и NOT RUN. После завершения проверьте `cleanup=verified` и отсутствие объектов с метками серии.

```powershell
docker --context desktop-linux ps -a --filter label=io.deszo.project=EXP-002 --format '{{.Names}}'
docker --context desktop-linux volume ls --filter label=io.deszo.project=EXP-002 --format '{{.Name}}'
docker --context desktop-linux network ls --filter label=io.deszo.project=EXP-002 --format '{{.Name}}'
```

В новый набор результатов включайте по одному целому запуску на конфигурацию. В отдельной копии эксперимента укажите идентификаторы списком для каждого варианта в [selection.json](qa/selection.json) и выполните `& $python iam-02/qa/evidence.py --write`, затем проверку без `--write`. Команда с флагом пересоздаёт только производные файлы IAM-01R и IAM-02 в reports. Исходные файлы IAM-01 остаются прежними. Для этой серии у A5 и A6 появились тайм-ауты браузера, поэтому каждый из них запущен повторно. Алгоритм отбора минимизирует количество сценариев с `TimeoutError` в целом развёртывании. При равенстве выбирается более ранний запуск. Сравнение серий требует независимого повтора. Входы и результаты разных развёртываний нельзя собирать по принципу лучшей оценки для каждого сценария.
