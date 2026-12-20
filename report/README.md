# Краткий отчёт

[Готовый PDF](brief-report.pdf) занимает одну страницу A4. [Исходник](brief-report.tex) подготовлен по [краткому шаблону кафедры](https://github.com/spbu-se/practice-templates/blob/main/brief-report/brief-report-template.tex). Сведения об авторстве и лицензии шаблона приведены в [NOTICE](../NOTICE.md).

## Сборка

Нужны XeLaTeX, поддержка русского языка в Polyglossia, FreeSerif и DejaVu Sans Mono. В TeX Live установите пакеты для XeTeX, кириллицы и шрифтов, а также `titlesec`, `titling`, `bookmark`, `csquotes`, `xcolor` и `booktabs`. Поддерживаются системные шрифты или файлы шрифтов в дереве TeX Live.

Из корня репозитория выполните две сборки, чтобы обновились ссылки.

```sh
cd report
xelatex -interaction=nonstopmode -halt-on-error brief-report.tex
xelatex -interaction=nonstopmode -halt-on-error brief-report.tex
```

[Сохранность документов](../docs/early.md) · [216 контрольных запусков](../docs/context.md) · [Экспорт отчётов](../docs/exports.md) · [Журналы REPROD](../docs/reprod.md) · [Запись после переименования](../docs/activity.md) · [Проверка на трассах API](../docs/public_api_benchmark.md) · [Презентация](../presentation/TraceGuard.pptx) · [Обзор литературы](../docs/related_work.md)
