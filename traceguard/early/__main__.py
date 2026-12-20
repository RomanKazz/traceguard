"""Capture only on explicit request. Report and verify use local files only."""

from argparse import ArgumentParser
from pathlib import Path
from .capture import collect, OUTPUT


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["capture", "one", "report", "verify", "sweep"])
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    if args.action in ("capture", "one"):
        collect(args.output, single=args.action == "one")
    elif args.action == "sweep":
        from .sweep import run

        run()
    else:
        from .report import report

        report(args.output, verify=args.action == "verify")


if __name__ == "__main__":
    main()
