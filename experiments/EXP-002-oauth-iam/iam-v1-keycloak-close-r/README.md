# IAM-V1-KEYCLOAK-CLOSE-R

18 декабря 2026 · **BLOCKED**, 16/18 локально, открыты V09 и V10. [Отчёт](../reports/IAM-V1-KEYCLOAK-CLOSE-R.md) · [Сводка](../reports/IAM-V1-KEYCLOAK-CLOSE-R.json) · [20 сценариев](../reports/IAM-V1-KEYCLOAK-CLOSE-R.csv) · [63 ID](legacy-coverage.csv) · [V03](V03.md) · [I07](I07.csv) · [Сроки](TIME.md) · [Проверка K1–K6](../reports/IAM-V1-KEYCLOAK-CLOSE-R-review.md).

## Проверка без Docker и сети

Из корня EXP-002, Python 3.11, локальный Git с полной историей исследования, без -O. [SCOPE](SCOPE.json) сохраняет исходное задание со статусом PLANNED. [Фактический выбор](series.json) относится к этому отчёту. Выполнение первой команды входит в проверку последней.

```powershell
python -B iam-v1-keycloak-close/verify.py
python -B iam-v1-keycloak-close-r/independent.py iamv1qr-a-e719c670a0 --main iamv1cr-main-f6c8e2ecdd
python -B iam-v1-keycloak-close-r/verify.py
```

Вторая команда сверяет независимый повтор, старые результаты, короткую шкалу, времена RT и восстановление. При наличии локального bare-зеркала Keycloak для повторной сверки исходников к ней можно добавить аргумент --source с путём к зеркалу. В [указателе](sources.json) приведены Git blob, SHA-256 и участки кода тега. Архивная проверка использует сохранённые хеши и собственную Git-историю. Она не скачивает upstream и не воспроизводит сетевые решения AS. Для воспроизведения арифметики см. [K5](../iam-v1-keycloak-close/time_model.py) и projection в [independent.py](independent.py).

Таблицы и машинный отчёт можно пересобрать командой `python -B iam-v1-keycloak-close-r/report.py` по зафиксированным сериям. Сначала проверить исходный архив. Сценарий перезаписывает локальные производные файлы и их хеши. Он не меняет наблюдения. Нормализация CRLF → LF.

## Протокол и все попытки

| Роль | Git | Наблюдения | Манифест | Выбор |
|---|---|---|---|---|
| Независимый A1-ON K1 | 731e3dd | [e719c670a0](../runs/iamv1qr-a-e719c670a0/cases.json) | [ресурсы](../runs/iamv1qr-a-e719c670a0/manifest.json) | [Сверка](INDEPENDENT.md), 511,656 с |
| CR-OPS MAIN 1 | 9bf483b | [495e78e17e](../runs/iamv1cr-main-495e78e17e/cases.json) | [ресурсы](../runs/iamv1cr-main-495e78e17e/manifest.json) | 347,281 с. Технический пропуск проверки журналов, не зачтён |
| CR-KEYS | da13b6f | [af9f855d3d](../runs/iamv1cr-keys-af9f855d3d/cases.json) | [ресурсы](../runs/iamv1cr-keys-af9f855d3d/manifest.json) | 264,312 с. Диагностика ключей и discovery |
| CR-OPS MAIN 2 | 1c74545 | [f6c8e2ecdd](../runs/iamv1cr-main-f6c8e2ecdd/cases.json) | [ресурсы](../runs/iamv1cr-main-f6c8e2ecdd/manifest.json) | 281,125 с. Первый полный MAIN |
| CR-OPS CONFIRM | 1c74545 | [ea58d0c81e](../runs/iamv1qr-a-ea58d0c81e/cases.json) | [ресурсы](../runs/iamv1qr-a-ea58d0c81e/manifest.json) | 483,313 с. Прямое подтверждение на итоговом импорте |

Ссылки в CSV вида MAIN:обозначение или CONFIRM:обозначение соответствуют ключам верхнего уровня cases.json в указанных двух строках. Выбор не переносит чужой PASS. Подробности об исправлении проверки журналов приведены в [MAIN](MAIN.md). Журнал первой попытки сохраняет все 80 наблюдений I07. Итоговая таблица [I07.csv](I07.csv) использует полную вторую попытку, одна строка на сочетание объекта, действия и субъекта.

## Повтор коротких серий

Условия [CLOSE](../iam-v1-keycloak-close/README.md), [подготовка](../iam-v1-qualification-r/README.md), [закреплённое окружение](../iam-02s/requirements.txt) с pywin32 и Chromium Playwright. Только Windows, Docker Desktop desktop-linux, WSL2, уже имеющиеся локальные образы по digest. Не загружать и не собирать образы при запуске. Сверить контекст, диски и резервы [SERIES](SERIES.md), свободные loopback-порты 443, 8765, 8766, 19443, 19444, отсутствие чужого стенда EXP-002. Сверить Git-код и критерии перед каждой серией. Прошлые попытки воспроизводимы по code_commit из манифеста. Код исправленного MAIN отличается от первой попытки. Авторский запуск K1 не является независимым.

```powershell
python -B -u iam-v1-keycloak-close-r/run.py K1
python -B -u iam-v1-keycloak-close-r/run.py KEYS
python -B -u iam-v1-keycloak-close-r/run.py MAIN
python -B -u iam-v1-keycloak-close-r/run.py CONFIRM
```

По одной команде, [K1](REPLAY.md) отдельно у проверяющего. [KEYS](KEYS.md) на одноразовом D0. [MAIN](MAIN.md) и [CONFIRM](CONFIRM.md) на двух новых D0 одного варианта. Перед следующим запуском проверить cleanup и нулевой remaining, state, отсутствие gap, выводы до любого повтора. EXECUTED означает окончание последовательности, оценка зависит от наблюдений. Первое обязательное нарушение останавливает вариант. Любой повтор технического сбоя требует сохранения попытки и документированной коррекции.

У каждого запуска свои изолированные TLS, БД и сеть. Контейнеры ограничены суммарно 3 vCPU и 2432 MiB, тесты Windows Job — 1 vCPU и 1664 MiB вместе с Chromium, Python, Gateway и CLI. Лимит времени 1200 с. Хостовый peak commit и суммарные лимиты проверены. Одновременный физический RSS всех процессов не измерялся. Диск контролируется замерами свободного места и роста общего VHDX, отдельной квоты и точного непрерывного пика нет. Во всех пяти запусках длительность ниже лимита, остаток собственных контейнеров, сетей и томов 0/0/0. Максимум peak commit Windows Job по сериям 809,68 MiB. У upstream Docker округлил 1,05 vCPU до 1,049999936, суммарный предел с хостом 3,999999936 vCPU. Минимум свободного места Windows по зарегистрированным точкам 37,807 GiB. Максимальное наблюдаемое увеличение длины VHDX 0 байт. Это не измерение занятых страниц внутри виртуального диска. Не выполнять очистку иных ресурсов. [LONG](LONG-plan.md), внешние подключения и production вне выполненной работы.
