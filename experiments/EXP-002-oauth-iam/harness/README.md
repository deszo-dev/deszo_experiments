# IAM-01. Локальное воспроизведение

Запускать из `experiments/EXP-002-oauth-iam` в рабочей копии Git. Команды рассчитаны на PowerShell 7, Python 3.11 и локальный Docker Desktop с WSL2, контекстом `desktop-linux` и платформой linux/amd64. Исходные данные и ожидаемые результаты описаны в [профиле](../iam-00/PROFILE.md), [дополнении](../iam-01/profile.json) и [CASES](../iam-00/CASES.json). [Отчёт](../reports/IAM-01.md) указывает варианты конфигурации и ограничения.

## Проверка уже полученных результатов

Для проверки хешей и таблиц достаточно Python 3.11. Эти две команды работают без сети, Docker и дополнительных пакетов.

```powershell
python iam-01/verify.py
python iam-01/review.py
```

Первая команда сравнивает [основную выборку](../iam-01/selection.txt) с исходными файлами, реестром образов и [первичной таблицей](../reports/IAM-01.csv). Вторая включает [дополнительные запуски](../iam-01/supplements.txt) и проверяет [разбор по сценариям](../reports/IAM-01-reviewed.csv) и [вариант с резервом](../reports/IAM-01-reserve.csv). Флаг `--write-matrix` явно перезаписывает соответствующий CSV. Проверка SHA-256 использует UTF-8 с переводами строк LF. Хеш D0 вычислен после добавления service1 и сериализации с сортировкой ключей. Сканирование на секреты эвристическое.

## Подготовка нового запуска

1. Выделить Docker не меньше 4 vCPU и 6 GiB памяти. Для одновременной работы стека и отдельного тестового IdP ориентиром служит проверенный хост с 8 vCPU и 8,22 GB памяти Docker. Проверить свободное место на томе Docker Desktop, размер диска WSL2, учёт образов и текущие контейнеры. Клиент проверяет стандартное расположение `Docker/wsl/disk/docker_data.vhdx` и запас 24 GiB на томе. Автоматической очистки хоста нет.
2. Нужны свободные локальные порты 8765, 8766, 19443, 19444 и 19445. Для A6 и дополнительного A5 нужна свободная внутренняя подсеть `172.30.231.0/28`. Запускать последовательно, с корректными системными часами. Во время O13 ждать фактического истечения токена или предела 300 с. Ручное изменение часов исказит результат.
3. Установить пакеты в отдельное окружение. Из реестров загружаются только закреплённые манифесты. Если файлы уже есть, можно пропустить загрузку. В ходе сценариев Docker использует `--pull never`. Доступ к облачным аккаунтам, hosts, сертификатам ОС и производственным объектам не нужен.

```powershell
docker --context desktop-linux system df
docker --context desktop-linux ps -a --filter label=io.deszo.project=EXP-002
Get-PSDrive -Name C
Get-Item -LiteralPath "$env:LOCALAPPDATA\Docker\wsl\disk\docker_data.vhdx" | Select-Object Length
uv venv --python 3.11 .venv
$python = '.\.venv\Scripts\python.exe'
uv pip install --python $python -r harness/requirements.txt
& $python -m playwright install chromium
& $python -m unittest discover -s tests
$images = Get-Content -Raw -LiteralPath iam-01/images.json | ConvertFrom-Json
$reserve = Get-Content -Raw -LiteralPath iam-01/reserve/lock.json | ConvertFrom-Json
docker --context desktop-linux pull --platform linux/amd64 $reserve.image
if ($LASTEXITCODE) { throw 'Reserve image unavailable' }
foreach ($item in $images.PSObject.Properties) {
    docker --context desktop-linux pull --platform linux/amd64 $item.Value.image
    if ($LASTEXITCODE) { throw 'Image unavailable' }
}
```

## Выполнение

```powershell
function Invoke-IamExperiment([string]$Runner, [string]$Arm) {
    $running = docker --context desktop-linux ps -aq --filter label=io.deszo.project=EXP-002
    if ($LASTEXITCODE -or $running) { throw 'Check Docker and existing EXP-002 resources' }
    if ($Arm) { & $python -u $Runner $Arm } else { & $python -u $Runner }
    if ($LASTEXITCODE) { throw 'Review the manifest and cleanup before continuing' }
}
foreach ($arm in 'A1', 'A5', 'A7', 'A6', 'A9') {
    Invoke-IamExperiment harness/run.py $arm
}
foreach ($arm in 'A1', 'A5', 'A7', 'A6') {
    Invoke-IamExperiment iam-01/followup.py $arm
}
Invoke-IamExperiment iam-01/composition.py
Invoke-IamExperiment iam-01/sessions.py
Invoke-IamExperiment iam-01/reserve/authorizer.py
```

При ненулевом коде запуска последовательность останавливается. После проверки причины и подтверждения очистки оставшиеся вызовы выполняются по одному. В частности, после ошибки запуска A9 использован [дополнительный вариант A9](../iam-01/composition.py) с отдельным временным ключом AES согласно [поставке SQLite](https://github.com/AuthPlane/authserver/blob/v0.2.4/deploy/docker-compose.sqlite.yml). [Отдельный тест сессий A5](../iam-01/sessions.py) читает вложенную коллекцию сессий Logto.

[Резерв A10](../iam-01/reserve/README.md) проверен после двух неудавшихся запусков A9. Параметры продукта принимает локальный процесс через CLI. Входные файлы и ключи временные. Для ознакомления с доказательствами этих запусков достаточно двух команд в начале инструкции.

Для одной проверки можно выполнить только `& $python harness/run.py A1`. Каждое выполнение получает новый `run_id`, временный CA, тестовые секреты и отдельный проект Compose. В `runs/<run_id>/` остаются только `manifest.json` и `cases.json`. Успешное завершение процесса означает завершение сбора результатов. Вывод о прохождении конкретного теста даёт поле `verdict`. При проблеме запуска проверять `blocker` или `reason`. Проверить отдельный основной запуск можно командой `python iam-01/verify.py <run_id>`. Флаг `--historical` показывает расхождения с ранними версиями кода для отдельных базовых прогонов. Для просмотра всех манифестов, включая диагностику и дополнительные запуски, используйте `python iam-01/audit.py`. Диагностические результаты в выборку не подмешиваются.

## Устройство стенда

- [lab.py](lab.py) создаёт изолированный проект, закрепляет образы, CA, сетевые интерфейсы, лимиты и проверяет состав стека. [providers.py](providers.py) формирует конфигурацию штатными средствами. [setup_clients.py](setup_clients.py) использует административный API там, где нужен второй шаг после старта.
- [checks.py](checks.py) запускает внешний Chromium, принимает callback и проверяет подпись и claims. [resource.py](resource.py) обслуживает только синтетический GET объекта RS-A. [scenarios.py](scenarios.py) и [identity.py](identity.py) фиксируют результаты. [run.py](run.py) сверяет исходную редакцию, создаёт каталог и манифест.
- [followup.py](../iam-01/followup.py) и [federation.py](../iam-01/federation.py) работают на новых стеках. Меняются настройки подключения IdP и административных клиентов. Для каждого дополнительного запуска указаны собственные хеши исходников.
- Доступ с хоста ограничен loopback. Внутренняя сеть приложений изолирована. Временный Caddy публикует только 127.0.0.1:19443. Python доверяет локальному CA, одноразовый Chromium доверяет ключу тестового сертификата по SPKI. Закрытые ключи и действующие параметры не включены в отчёт. Сохранять сырые ответы, логи, HAR, снимки состояния браузера или сгенерированные конфигурации нельзя.

## Проверка очистки

```powershell
docker --context desktop-linux ps -a --filter label=io.deszo.project=EXP-002
docker --context desktop-linux volume ls --filter label=io.deszo.project=EXP-002
docker --context desktop-linux network ls --filter label=io.deszo.project=EXP-002
```

Ожидаются пустые списки после последнего запуска и `cleanup=verified` в манифестах. Остановка адресована конкретному проекту. Перед удалением его volumes проверяются одновременно метки запуска и срока хранения. При аварийном прерывании отдельно проверить владельца каждого оставшегося объекта по `io.deszo.run` и `com.docker.compose.project`. Общая очистка Docker не требуется. Образы остаются в локальном кеше.
