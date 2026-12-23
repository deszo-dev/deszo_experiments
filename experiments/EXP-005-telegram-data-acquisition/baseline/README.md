# Исходный снимок TGA-00

Снимок сделан 23.12.2026. Оригиналы находятся внутри защищённого каталога данных. Из Git воспроизводятся работающие версии и тесты. Прежние документы и скрипты могли содержать индивидуальные настройки, адреса и абсолютные пути, поэтому точные копии хранятся локально.

| Исходное расположение | Сохранённая версия относительно каталога данных | Текущая реализация |
|---|---|---|
| Серверы, `config.py`, `exporter.py`, `tdl_bridge.py` | `baseline/*.py` | [src](../src/) |
| HTML, JS, CSS, запуск и зависимости | `baseline/templates`, `baseline/static`, `baseline/start.bat`, `baseline/requirements*.txt` | [start.bat](../start.bat), [интерфейсы](../src/templates/), [версии](../requirements-lock.txt) |
| PowerShell и массовая выгрузка | `baseline/tdl_test_export.ps1`, `baseline/tools/bulk_tg_jobs.mjs` | [scripts](../scripts/) |
| Тесты и документы | `baseline/tests`, `baseline/README.md`, `baseline/tools/README.md` | [Тесты](../tests/), [руководство](../README.md) |
| Каталог, исследовательские скрипты, отчёты и SQL | `baseline/research/telegram_jobs_2026-09-29` | [Пример](../use-cases/jobs-and-resumes/) и рабочий каталог `research/telegram_jobs_2026-09-29` |
| Классификаторы, список каналов и генератор CSV | `baseline/tools`, `baseline/outputs` | [Обработка](../use-cases/jobs-and-resumes/tools/), `datasets/` |
| Результаты | `tg_chats`, `tg_resumes_md`, `archives`, `outputs` | Хранятся без перезаписи. Повторный анализ пишет в `generated` и `databases` |
| Portable tdl | `runtime/tdl` | [Проверка сборки](../scripts/setup_tdl.py) |
| Три локальных файла авторизации | `sessions/browser`, `sessions/cli` | Приватные рабочие копии, исключены из пофайлового реестра |

Не запускать исходный снимок поверх скопированного архива. Для работы предназначены действующие команды EXP-005. Отдельный демонстрационный бот и его тест, кеши Python, старое виртуальное окружение и ссылка `node_modules` на внешний runtime не являются частью снимка. В нём сохранены старые файлы оболочки Studio для сравнения.

## Сверка

```powershell
.\.venv\Scripts\python.exe scripts\verify_migration.py --archives
```

Проверка читает только перечисленные в `migration.jsonl` файлы и сравнивает сводные значения с `migration-summary.json`. Дополнительная опция `--source <путь>` сверяет с исходным деревом, когда оно доступно. Новые выгрузки не меняют набор исходных записей. Старые пути внутри текстов первичных отчётов остаются историческими сведениями.

Для проверки чистого профиля при переносе использован отдельный `.local/check clean profile`. Там находится только комплект tdl без переписок и авторизации. Его можно использовать, задав временный `TG_DATA_DIR` на этот каталог для повторной проверки запуска.
