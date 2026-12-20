"""Generate the standalone dashboard directly from the public, validated data."""

import argparse
import csv
import io
import json
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from .public import PROJECT, RESULT, PLAN, check
from ..api_validation import RESULTS as API_RESULTS
from ..reprod import RESULTS as REPROD_RESULTS
from .. import reprod_extension
from ..context import benign, exports
from ..context.evidence import corpus, tasks
from ..context.features import TEST, FREEZE, PLAN_DATA, RESULTS, TABLE
from ..native_suite import load
from ..study.models import require

PAGE = PROJECT / "docs/TraceGuard_early.html"
CSV = PROJECT / "experiments/early_sessions.csv"
TEMPLATE = Path(__file__).with_name("page.html")
ARCHIVE = PAGE.with_name("TraceGuard_demo.zip")
OFFLINE_FILES = (
    PAGE,
    CSV,
    TABLE,
    reprod_extension.TABLE,
    PAGE.with_name("TraceGuard_results.html"),
    PAGE.with_name("TraceGuard_demo.html"),
)
GUIDE = """TraceGuard · Демонстрация без подключения к сети

Распакуйте архив целиком и откройте TraceGuard_early.html в браузере.
Вверху выберите режим и номер сеанса. В режиме с паузой 200 мс
сохранились 360 из 384 исходных документов при локальной обработке
и 192 при обработке на Mac. В сеансе 8 без пауз на 32 файлах
виден случай, когда добровольная остановка опоздала.
Таблица early_sessions.csv содержит данные каждого из 12 сеансов.

В разделе «Новые сценарии» выберите пару заданий и сдвиньте ползунок.
В последней паре все десять признаков совпадают, а исходные записи
сохранились только в одном задании. В таблице context_sessions.csv
есть решения по каждому из 216 запусков этой отдельной серии.

В разделе «Экспорт» показаны результаты ещё 96 запусков, не входивших в обучение.
Выберите создание таблицы из памяти, затем сортировку строк.
В обоих случаях десять признаков совпали при разных результатах.

В разделе «REPROD» собраны результаты для 31 журнала из 89 выбранных.
Остальные 58 не удалось получить. Они исключены из подсчёта сигналов.
Меняйте группу и выбирайте отдельный журнал. В таблице
reprod_extension.csv есть строка на каждый из 89 журналов.
Статус unavailable означает, что записи нет. Решения оставлены пустыми.
Отдельно можно открыть пилотную серию и перейти от журналов к окнам.
В шести пилотных журналах есть 15 813 окон для каждой модели.
Журнал 394 остался в числе проверок без сигнала.
Расчёт выполнен по записям запусков вымогателей.
Источник — A. Gehani и соавторы, REPROD, 2023, CC BY 4.0.
https://doi.org/10.5281/zenodo.8123115
https://creativecommons.org/licenses/by/4.0/

В разделе «Windows API» сравните результаты после 20, 50 и 100 вызовов.
Это классификация ранее опубликованных числовых записей.

Два файла относятся к более ранним экспериментам.
TraceGuard_results.html показывает предыдущие сравнения.
TraceGuard_demo.html позволяет разобрать 39 отдельных запусков.
Результаты разных экспериментов нельзя складывать.

Для имитаций использовались специально созданные документы.
Демонстрация показывает сохранённые результаты и не меняет файлы.
Код и описание методики — https://github.com/RomanKazz/traceguard
"""


def context_traces():
    """Keep actual Windows scores and selected input fractions in operation order."""
    study = load(RESULTS)
    traces = [{} for _ in range(study["test"]["sessions"])]
    for c in corpus(TEST, "test"):
        slot = c["session"]
        _, _, n, pause, _ = tasks("test", slot)[c["job"]]
        require(len(c["windows"]) == n - 1, "The dashboard expects one decision per rename after the first")
        series = []
        for w in c["windows"]:
            series.append(
                [
                    round(w["score"], 6),
                    int(w["alert"]),
                    int(w["base"] >= 0.5),
                    *[round(w["x"][i], 6) for i in (3, 4, 9)],
                    int(w["published"] < c["end"]),
                ]
            )
        traces[slot - 1][c["job"]] = dict(pause=pause, series=series)
    return dict(
        pairs=PLAN_DATA["test"],
        traces=traces,
        methods=study["overall"],
        limits=load(FREEZE)["thresholds"],
        twins=study["coincident_inputs"],
    )


def follow_up():
    """Keep enough identifiers for an audit, without raw paths or model input sequences."""
    data = load(reprod_extension.RESULTS)
    extra = load(reprod_extension.EXTRA_RESULTS)
    coverage = data["coverage"]
    groups = dict(
        overall=data["overall"],
        checkpoint=coverage["checkpoint"],
        additional=coverage["additional"],
        **data["groups"],
    )
    rows = []
    require(len(data["records"]) == len(extra["records"]) == 31, "Missing follow-up records")
    for r, s in zip(data["records"], extra["records"]):
        require(r["member"] == s["member"] and r["status"] == s["status"], "Different follow-up record")
        rows.append(
            dict(
                member=r["member"],
                status=r["status"],
                files=r["new_files"],
                density=r["density_change"],
                processes=len(r["instances"]),
                windows=sum(p["windows"] for p in r["instances"]),
                alerts={**r["alerts"], **s["alerts"]},
            )
        )
    return dict(groups=groups, records=rows, paired=data["paired"], transfer=extra["overall"])


def render():
    data = load(RESULT)
    reports = load(exports.RESULTS)
    payload = dict(
        summary=data["summary"],
        sessions=data["sessions"],
        attempts=data["attempts"],
        plan=load(PLAN),
        context=context_traces(),
        real=load(REPROD_RESULTS),
        follow=follow_up(),
        benign=load(benign.RESULTS)["overall"],
        exports={k: reports[k] for k in ("overall", "tasks", "post_hoc")},
        api=load(API_RESULTS)["summary"],
    )
    encoded = json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":")).replace(
        "<", "\\u003c"
    )
    return TEMPLATE.read_text(encoding="utf-8").replace("@@DATA@@", encoded)


def session_table():
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(
        [
            "session",
            "order",
            "saved_observe",
            "saved_host",
            "saved_windows",
            "delta_files",
            "host_partial",
            "voluntary_saved_32",
            "voluntary_saved_128",
            "alert_ms_32",
            "alert_ms_128",
            "alert_ms_paced",
            "false_alerts",
            "watcher_errors",
            "lost_etw",
            "baseline_ms",
            "monitored_ms",
        ]
    )
    data = load(RESULT)
    controls = load(PLAN)["controls"]
    for i, session in enumerate(data["sessions"], 1):
        m, c, t = session["modes"], session["cooperative"], session["cases"]
        writer.writerow(
            [
                i,
                session["order"],
                *[m[k]["saved"] for k in "OFE"],
                m["E"]["saved"] - m["F"]["saved"],
                m["F"]["partial"],
                c["respond-32"]["saved"],
                c["respond-128"]["saved"],
                *[t[k]["latency_ms"].get("early") for k in ("simulation-32", "simulation-128", "O")],
                sum("early" in t[k]["alerts"] for k in controls),
                session["watcher_errors"],
                session["events_lost"],
                session["baseline_ms"],
                session["monitored_ms"],
            ]
        )
    return out.getvalue()


def archive_entries():
    return {"README.txt": GUIDE.encode("utf-8"), **{p.name: p.read_bytes() for p in OFFLINE_FILES}}


def build_archive():
    with ZipFile(ARCHIVE, "w") as archive:
        for name, body in archive_entries().items():
            # Fixed ZIP metadata keeps local paths, permissions and timestamps out of the download.
            entry = ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, body, compress_type=ZIP_DEFLATED, compresslevel=9)


def verify():
    require(CSV.read_text(encoding="utf-8") == session_table(), "Outdated session table")
    require(PAGE.read_text(encoding="utf-8") == render(), "Outdated public results page")
    with ZipFile(ARCHIVE) as archive:
        expected = archive_entries()
        require(archive.namelist() == list(expected), "Unexpected files in the offline demo")
        for name, body in expected.items():
            require(archive.read(name) == body, f"Outdated offline demo file: {name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    check()
    if args.check:
        verify()
    else:
        CSV.write_bytes(session_table().encode("utf-8"))
        PAGE.write_bytes(render().encode("utf-8"))
        build_archive()
    print(PAGE)
