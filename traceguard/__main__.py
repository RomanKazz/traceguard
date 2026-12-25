"""Command line entry point: python -m traceguard analyze ..."""

import argparse
import json
import sys

from .engine import RuleEngine
from .model import FileEvent
from .policy import Policy


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m traceguard", description="TraceGuard · Анализ файловых событий Windows")
    subparsers = parser.add_subparsers(title="Команды", dest="command", required=True)
    public = subparsers.add_parser("check", help="повторить опубликованные расчёты без исходных журналов")
    public.add_argument(
        "--exact", action="store_true", help="потребовать побайтового совпадения после повторного обучения"
    )
    public.add_argument("--refit", action="store_true", help="повторить обучение моделей ETW и сравнить решения")
    subparsers.add_parser("verify", help="проверить исходные записи на локальном стенде")
    subparsers.add_parser("early", help="открыть итоговые графики и разбор ошибок")
    subparsers.add_parser("demo", help="сравнить методы на первых 39 запусках")
    subparsers.add_parser("results", help="открыть графики предварительных опытов")
    analyze = subparsers.add_parser("analyze", help="проверить события JSONL по правилам")
    analyze.add_argument("--policy", required=True, help="файл правил в формате JSON")
    analyze.add_argument("--events", required=True, help="события JSONL в порядке времени")
    args = parser.parse_args(argv)

    if args.command == "check":
        from .early.public import check
        from .context.__main__ import check as context_check
        from .context.benign import report as benign_check
        from .context.exports import report as exports_check
        from .api_validation import check as api_check
        from .reprod import check as external_check
        from . import reprod_extension

        try:
            check(refit=args.refit, strict=args.exact)
            context_check(retrain=args.refit, strict=args.exact)
            benign_check()
            exports_check(retrain=args.refit, exact=args.exact)
            api_check()
            external_check()
            reprod_extension.extra_check(reprod_extension.check())
            from .activity.__main__ import check as activity_check
            activity_check(retrain=args.refit, strict=args.exact)
            from .context.write_study import check as write_check
            write_check(refit=args.refit, exact=args.exact)
        except (ValueError, KeyError, TypeError, IndexError, OSError, ImportError) as exc:
            print("Ошибка проверки. " + str(exc), file=sys.stderr)
            return 1
        return 0
    if args.command == "verify":
        from pathlib import Path

        root = Path(__file__).resolve().parents[1]
        if not (root / "recordings" / "early-v1" / "report.json").is_file():
            parser.error(
                "Для полного аудита нужны исходные записи стенда. "
                "Для открытых данных выполните python -m traceguard check."
            )
        from .verify import main as verify

        return verify()
    if args.command in ("demo", "results", "early"):
        import webbrowser
        from pathlib import Path

        page = Path(__file__).resolve().parents[1] / ("docs/TraceGuard_" + args.command + ".html")
        if not page.is_file():
            module = {
                "demo": "traceguard.study report",
                "results": "traceguard.results_page",
                "early": "traceguard.early.page",
            }[args.command]
            parser.error("Сначала соберите страницу через python -m " + module)
        print(page)
        return 0 if webbrowser.open(page.as_uri()) else 1

    try:
        with open(args.policy, encoding="utf-8") as stream:
            policy = Policy.from_dict(json.load(stream))
        engine = RuleEngine(policy)
        with open(args.events, encoding="utf-8") as stream:
            for line_number, line in enumerate(stream, start=1):
                if not line.strip():
                    continue
                try:
                    event = FileEvent.from_dict(json.loads(line))
                    for alert in engine.process(event):
                        print(json.dumps(alert.to_dict(), ensure_ascii=False))
                except (ValueError, json.JSONDecodeError) as exc:
                    raise ValueError("{}:{}: {}".format(args.events, line_number, exc)) from exc
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print("Ошибка. {}".format(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
