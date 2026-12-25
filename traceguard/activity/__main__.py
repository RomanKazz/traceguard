"""Replay both orders of file operations. Public checks do not start a collector."""

import argparse
import sys
from .report import publish


def check(retrain=False, strict=False, local=False, *, write=False):
    from . import matched, holdout, review, external
    from ..early import burst

    data = publish(not write, retrain=retrain, strict=strict, local=local)
    summary = data["reused_logs"]
    for title, part in (("Основная проверка", data), ("Строки разной длины", data["followup"])):
        print(f"Запись после переименования. {title}, {part['test']['processes']} запусков ETW.")
        print("Метод            TP    FP    FN    TN    Сбалансированная точность")
        for key, r in part["overall"].items():
            print(
                f"{key:14s} {r['tp']:4d}  {r['fp']:4d}  {r['fn']:4d}  {r['tn']:4d}    {r['balanced_accuracy']:.2%}"
            )
    print(
        f"Повторный анализ тех же журналов REPROD. Из {summary['known']} с установленным процессом "
        f"сигнал дали {summary['original_alerts']}, с учётом обоих порядков — "
        f"{summary['combined_alerts']['forest']}. Не установлено: {len(summary['unknown'])}."
    )
    matched.check(retrain=retrain, strict=strict, local=local, write=write)
    holdout.check(retrain=retrain, strict=strict, local=local, write=write)
    review.check(local=local, write=write and local)
    external.check_series(write=write)
    burst.check(local=local)
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    public = commands.add_parser("check", help="сверить все опубликованные решения без Windows")
    public.add_argument("--refit", action="store_true", help="снова обучить модели и сверить решения")
    public.add_argument("--exact", action="store_true", help="проверить совпадение всех параметров")
    public.add_argument("--local", action="store_true", help="сверить с локальными сеансами Windows")
    commands.add_parser("source", help="сверить с уже загруженными архивами PML")
    fresh = commands.add_parser("holdout-source", help="сверить векторы с шестью новыми журналами REPROD")
    fresh.add_argument(
        "--download", action="store_true", help="загрузить отсутствующие архивы с записями PML"
    )
    validation = commands.add_parser("validation-source", help="сверить векторы следующей серии REPROD")
    validation.add_argument("--download", action="store_true", help="загрузить отсутствующие записи PML")
    commands.add_parser("freeze-expanded", help="зафиксировать лес до начала новых заданий")
    commands.add_parser("report", help="пересчитать таблицу и сводку")
    commands.add_parser("freeze", help="однократно зафиксировать пороги и лес до начала теста")
    collect = commands.add_parser("collect", help="записать сеансы в виртуальной машине Windows")
    collect.add_argument("phase", choices=("train", "test", "stress", "matched", "holdout"))
    commands.add_parser("freeze-mixed", help="зафиксировать лес и правила до парной проверки")
    args = parser.parse_args()
    try:
        if args.command == "check":
            check(args.refit, args.exact, args.local)
        elif args.command == "report":
            check(write=True)
        elif args.command == "source":
            from .archive import source

            source()
        elif args.command in ("holdout-source", "validation-source"):
            from .external import source

            source(download=args.download, series=args.command.split("-")[0])
        elif args.command == "freeze-expanded":
            from .holdout import freeze

            freeze()
        elif args.command == "freeze-mixed":
            from .matched import freeze

            freeze()
        elif args.command == "freeze":
            from .study import freeze

            freeze()
        else:
            from .capture import collect as run

            run(args.phase)
    except (ValueError, KeyError, TypeError, IndexError, OSError, ImportError) as exc:
        print("Ошибка проверки. " + str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
