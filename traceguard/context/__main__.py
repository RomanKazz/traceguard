"""Recompute the held-out comparison from numeric records or audit the private originals."""

import argparse
import sys

from .features import FREEZE
from .learn import refit
from .metrics import publish
from ..native_suite import load
from ..study.models import require


def check(retrain=False, strict=False, local=False):
    if local:
        from .release import release

        for phase in ("train", "test"):
            release(phase, verify=True)
    data = publish()
    if retrain or strict:
        reference = load(FREEZE)
        result = refit()
        changed = sum(result["changed_decisions"].values())
        print(
            f"Повторное обучение. Совпадение параметров {result['same_parameters']}, "
            f"изменившихся решений {changed}."
        )
        require(
            result["thresholds"] == reference["thresholds"]
            and result["oof"] == reference["oof"]
            and not changed,
            "Refit changed the validation counts, thresholds or predictions",
        )
        require(not strict or result["same_parameters"], "Context model differs after refitting")
    train, test = data["train"], data["test"]
    print(
        f"Контекст чтения и записи. Для обучения {train['processes']} запусков, "
        f"для проверки {test['processes']}. Пересчитано {train['decisions'] + test['decisions']} оценок."
    )
    print("Метод            TP    FP    FN    TN    Сбалансированная точность")
    for name, result in data["overall"].items():
        print(
            f"{name:14s} {result['tp']:4d}  {result['fp']:4d}  {result['fn']:4d}  {result['tn']:4d}"
            f"    {result['balanced_accuracy']:.2%}"
        )
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    replay = sub.add_parser("check", help="проверить данные и результаты без доступа к Windows")
    replay.add_argument("--refit", action="store_true", help="повторить обучение и подбор порогов")
    replay.add_argument("--exact", action="store_true", help="потребовать совпадения всех параметров")
    replay.add_argument("--local", action="store_true", help="сверить с исходной записью на стенде")
    collect = sub.add_parser("collect", help="сеансы Windows 11 в локальной ВМ Parallels")
    collect.add_argument("phase", choices=("train", "test"))
    sub.add_parser("freeze", help="однократно зафиксировать пороги и лес до начала теста")
    sub.add_parser("report", help="пересчитать таблицу и сводку из опубликованных числовых записей")
    args = parser.parse_args()
    try:
        if args.command == "check":
            check(args.refit, args.exact, args.local)
        elif args.command == "collect":
            from .capture import collect as run
            from .release import release

            run(args.phase)
            release(args.phase)
        elif args.command == "freeze":
            from .learn import freeze

            freeze()
        else:
            publish(verify=False)
            check()
    except (ValueError, KeyError, TypeError, IndexError, OSError, ImportError) as exc:
        print("Ошибка проверки. " + str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
