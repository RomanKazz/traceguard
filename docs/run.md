# Запуск и проверка TraceGuard

Все команды выполняются из корня проекта. В Windows вместо `python3` можно использовать `py`.

## Просмотр и проверка без Windows

Распакуйте [демонстрацию](TraceGuard_demo.zip) и откройте `TraceGuard_early.html`. В браузере можно переключать сеансы, сравнивать режимы остановки и разбирать отдельные ошибки. Для просмотра не нужны Python и подключение к сети.

[![Сравнение двух режимов в демонстрации TraceGuard](preview.png)](TraceGuard_demo.zip)

Если у вас есть копия репозитория и Python 3.9 или новее, расчёты можно проверить без дополнительных библиотек.

```sh
python3 -m traceguard check
python3 -m traceguard early
```

Команда `check` проверяет сохранённые входные данные, оценки моделей и итоговые таблицы. Она не включает мониторинг. Команда `early` открывает готовую страницу в браузере.

Для проверки [базовых правил](../examples/README.md) есть небольшой пример с событиями в JSONL.

## Демонстрация на Windows 11

Понадобятся .NET SDK 10 и PowerShell 5.1 или новее. Для сеанса ETW запустите PowerShell от имени администратора. При первой сборке нужен доступ к NuGet. Выберите один из сценариев.

| Команда PowerShell | Что показывает |
|---|---|
| `.\scripts\windows\Demo-Early.ps1` | За 15 секунд наблюдения сравнивает обычное сохранение с имитацией массового изменения. Выводит тревоги и задержку. |
| `.\scripts\windows\Demo-Context.ps1` | Сравнивает два леса на шести заданиях, в том числе при одинаковых объёмах чтения и записи. |
| `.\scripts\windows\Demo-Context.ps1 -Phase moveDemo` | Показывает обнаружение, ложную тревогу и пропуск при записи после переименования. Сопоставьте решения с числом потерянных строк в `missing_ids`. |
| `.\scripts\windows\Demo-Early.ps1 -Burst` | 12 пар запусков без пауз, 45 секунд записи ETW. Стенд создаёт около 768 МиБ тестовых файлов и останавливает только собственный дочерний процесс. |
| `.\scripts\windows\Demo-Context.ps1 -Phase moveHoldout -Slot 1 -Reconcile` | 16 преобразований таблиц. `alert` показывает исходную тревогу, `unresolved_alert` — тревогу после сверки, `needs_review` — все несовпадения, включая пропуски модели. Для других сеансов задайте `-Slot` от 2 до 8. |

Каждый сценарий работает с тестовыми файлами в отдельном подкаталоге `C:\TraceGuardLab\Protected` и выводит путь к результатам. В режимах `moveDemo` и `moveHoldout` программа также создаёт и удаляет временную метку в реестре текущего пользователя. Без `-Burst` детектор только наблюдает. [Условия новых опытов и сверка журналов REPROD](followup.md).

## Тесты и повторное обучение

Для macOS и Linux с Python 3.9 или 3.11 выполните следующие команды. В Windows замените `.venv/bin/python` на `.venv\Scripts\python.exe`.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-ml.lock.txt
.venv/bin/python -m unittest discover -s tests -q
.venv/bin/python -m traceguard check --refit
.venv/bin/python -m traceguard.early.page --check
```

- `check --refit` обучает модели ETW заново и сверяет решения. Для [обучения на трассах API](public_api_benchmark.md#воспроизведение) нужен исходный CSV.
- `check --exact` дополнительно проверяет точное совпадение моделей. Эталон получен на Apple silicon. При повторном обучении на x86-64 [параметры отдельных деревьев различались](activity.md#повторное-обучение-на-двух-архитектурах), итоговые решения по 512 процессам совпали.
- `traceguard.early.page --check` сверяет графики в README, HTML, таблицу сеансов и содержимое ZIP с результатами расчётов. Для их обновления выполните `python3 -m traceguard.early.page` без флага `--check`.

Проверки C# без сеанса ETW выполняются в обычной консоли Windows с .NET SDK 10.

```powershell
dotnet run --project collectors/TraceGuard.LiveAi -- --self-test
dotnet run --project collectors/TraceGuard.LiveAi -- --check-model experiments
```

[GitHub Actions](../.github/workflows/ci.yml) проверяет проект на Linux, macOS и Windows. Команда `python3 -m traceguard verify` предназначена для исходного стенда. Ей нужны локальные журналы из `recordings/`. Они содержат сведения о процессах и путях и в репозиторий не входят.
