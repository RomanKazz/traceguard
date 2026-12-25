"""Static README figures from the same measurements as the offline demo."""

from math import ceil
from statistics import mean
from xml.sax.saxutils import escape

from ..native_suite import load
from .public import PROJECT, RESULT

DATA = PROJECT / "experiments"
FIGURES = PROJECT / "docs" / "figures"


def text(x, y, label, style="", anchor="start"):
    return f'<text x="{x}" y="{y}" class="{style}" text-anchor="{anchor}">{escape(str(label))}</text>'


def rect(x, y, w, h, style):
    return f'<rect x="{x}" y="{y:.2f}" width="{w:.2f}" height="{h:.2f}" rx="2" class="{style}"/>'


def dot(x, y, style):
    return f'<circle cx="{x}" cy="{y:.2f}" r="4.5" class="{style}"/>'


def chart(title, subtitle, marks):
    body = "\n".join(marks)
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="376" height="210" viewBox="0 0 376 210">
<title>{escape(title)}</title>
<style>
text {{ font: 14px Arial, sans-serif; fill: #142f3e; font-variant-numeric: tabular-nums }}
.title {{ font-size: 18px; font-weight: bold }}
.label {{ font-size: 13px; fill: #415968 }}
.value {{ font-weight: bold }}
.bg {{ fill: #f5f8fa }} .track {{ fill: #dde6eb }} .end {{ fill: #8398aa }}
.hit {{ fill: #007565 }} .false {{ fill: #b34d14 }} .miss {{ fill: #b3c2cd }}
@media (prefers-color-scheme: dark) {{
  text {{ fill: #edf4f8 }} .label {{ fill: #b7c8d6 }}
  .bg {{ fill: #161f29 }} .track {{ fill: #303e4d }} .end {{ fill: #8196af }}
  .hit {{ fill: #49d4b8 }} .false {{ fill: #ffa76b }} .miss {{ fill: #536475 }}
}}
</style>
<rect width="376" height="210" class="bg" rx="9"/>
{text(18, 30, title, "title")}
{text(18, 52, subtitle, "label")}
{body}
</svg>
"""


def timing(sessions):
    runs = [s["cases"]["simulation-128"] for s in sessions]
    alarms = [r["latency_ms"]["early"] for r in runs]
    ends = [r["duration_ms"] for r in runs]
    # Three equal intervals with ticks in multiples of five milliseconds.
    step = 5 * ceil(max(ends) / (3 * 5))
    scale = 28 / step
    marks = []
    for i in range(4):
        y = 158 - 28 * i
        marks += [text(33, y + 4, step * i, "label", "end"), rect(42, y, 316, 1, "track")]
    for i, (alarm, end) in enumerate(zip(alarms, ends)):
        x = round(42 + (i + 0.5) * 316 / len(runs))
        marks += [rect(x - 6, 158 - end * scale, 12, end * scale, "end"), dot(x, 158 - alarm * scale, "hit")]
    marks.append(text(18, 191, "Среднее", "label"))
    for x, name, data, key in [(94, "Тревога", alarms, "hit"), (237, "Конец", ends, "end")]:
        value = f"{mean(data):.2f}".replace(".", ",")
        mark = dot(x, 186, key) if key == "hit" else rect(x - 5, 181, 10, 10, key)
        marks += [mark, text(x + 11, 191, f"{name} {value}", "value")]
    return chart("Время от первой записи, мс", f"{len(runs)} запусков · 128 файлов по 1 КиБ без пауз", marks)


def saved(results):
    marks = []
    labels = {
        "initial": "Весь журнал",
        "tail": "Новые записи",
        "signal": "Прямой сигнал",
        "repeat": "Повтор опыта",
    }
    for i, (key, name) in enumerate(labels.items()):
        row, y = results[key], 84 + 33 * i
        style = "end" if i < 2 else "hit"
        marks += [text(18, y, name), rect(155, y - 11, 163, 12, "track")]
        marks += [
            rect(155, y - 11, 163 * row["saved"] / row["files"], 12, style),
            text(358, y, row["saved"], "value", "end"),
        ]
    count = results["initial"]["files"]
    return chart("Сколько файлов сохранилось", f"Без пауз · {count} файла по 1 МиБ за сеанс", marks)


def comparison(methods):
    marks = [text(153, 82, "Выявлено", "label"), text(258, 82, "Ложные тревоги", "label")]
    for i, (key, name) in enumerate(
        [("previous", "Исходный лес"), ("forest", "Лес + чтение"), ("volume", "Правило")]
    ):
        row, y = methods[key], 112 + 37 * i
        marks.append(text(18, y, name))
        for x, metric, other, color in [(153, "tp", "fn", "hit"), (258, "fp", "tn", "false")]:
            n = row[metric]
            marks += [rect(x, y - 11, 65, 12, "track"), rect(x, y - 11, 65 * n / (n + row[other]), 12, color)]
            marks.append(text(x + 92, y, n, "value", "end"))
    base = methods["previous"]
    losses, normal = base["tp"] + base["fn"], base["fp"] + base["tn"]
    return chart(
        "Обнаружение потери строк", f"{losses} запусков с потерей строк и {normal} без потерь", marks
    )


def logs(series):
    marks = []
    for i, key in enumerate(("extension", "holdout", "validation")):
        row, y = series[key], 88 + 37 * i
        k, n = row["counts"]["union"], row["known"]
        marks += [text(18, y + 5, f"Серия {i + 1}"), text(358, y + 5, f"{k} из {n}", "value", "end")]
        for j in range(n):
            cy = y if n <= 15 else y - 7 + 14 * (j // 15)
            marks.append(dot(91 + 13 * (j % 15), cy, "hit" if j < k else "miss"))
    marks += [
        dot(23, 189, "hit"),
        text(35, 194, "Есть сигнал", "label"),
        dot(151, 189, "miss"),
        text(163, 194, "Нет сигнала", "label"),
    ]
    return chart("Журналы вымогателей REPROD", "Повторный анализ · одна точка — один журнал", marks)


def figures():
    return {
        FIGURES / "timing.svg": timing(load(RESULT)["sessions"]),
        FIGURES / "saved.svg": saved(load(DATA / "burst_results.json")["results"]),
        FIGURES / "comparison.svg": comparison(load(DATA / "context_results.json")["overall"]),
        FIGURES / "reprod.svg": logs(load(DATA / "writes_results.json")["reprod"]),
    }
