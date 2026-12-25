# Авторство и лицензии

Роман Казачков распространяет код TraceGuard на условиях [MIT](LICENSE). Сторонние библиотеки, наборы данных и шаблон отчёта сохраняют свои лицензии.

При разработке, тестировании, анализе результатов и подготовке материалов использовался ИИ-ассистент OpenAI Codex. Сам детектор работает локально и использует обученный случайный лес.

## Отчёт

[Шаблон краткого отчёта](https://github.com/spbu-se/practice-templates/blob/main/brief-report/brief-report-template.tex) © Кафедра системного программирования СПбГУ, 2025, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). В [адаптации](report/brief-report.tex) заполнены разделы, изменены настройки шрифтов и интервалов, убраны рекомендации и строка отдельного консультанта.

## Данные

- **Стенд TraceGuard.** В каталоге `experiments/` опубликованы обезличенные данные, параметры моделей и результаты собственных опытов на Windows. Исходные журналы стенда исключены из репозитория.
- **Windows API.** Angelo Oliveira, [Malware Analysis Datasets: API Call Sequences](https://doi.org/10.21227/tqqm-aq14), версия 1, 2019, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). После [обработки последовательностей](docs/public_api_benchmark.md) получены [прогнозы](experiments/api_group_predictions.csv) и [сводка](experiments/api_group_results.json).
- **REPROD.** Ashish Gehani, Omer Ahmed, Muhammad Musa, Maneesh Kumar Yadav, Shozab Hussain, Fareed Zaffar, Turyal Neeshat, Rja Batool, Andy Poggio, [Ransomware Execution PROvenance Dataset](https://doi.org/10.5281/zenodo.8123115), 2023, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Из каталога и 37 журналов получены [обезличенные входы, контрольные суммы, статусы и результаты](docs/reprod.md) в `experiments/reprod_*`. Для [проверки порядка операций](docs/activity.md) из 31 журнала повторно извлечены признаки и относительное время. Они входят в `activity_reprod.jsonl.gz`, `activity_clock.jsonl.gz` и разделы `reused_logs` в `activity_results.json` и `activity_matched_results.json`. Для [новой проверки](docs/followup.md) из двух последующих серий по 6 и 12 журналов извлечены признаки и время относительно первого события процесса. Данные и решения включены в `reprod_holdout*`, `reprod_validation*` и `reprod_timing.csv`. Для [проверки записи без переименования](docs/writes.md) из 49 журналов получены числовые признаки и относительные времена в `writes_reprod.jsonl.gz`, итоги включены в `writes_results.json`.

[Демонстрация](docs/TraceGuard_demo.zip) содержит инструкцию, HTML-страницы и таблицы результатов. Исполняемые образцы, исходные журналы и архивы внешних наборов в репозиторий не входят.

[Источники по классам угроз](docs/threat_traces.md) · [Научные публикации и аналоги](docs/related_work.md)
