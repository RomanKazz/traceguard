"""Generate the standalone dashboard directly from the public, validated data."""

import argparse
import csv
import io
import json
from pathlib import Path

from .public import PROJECT, RESULT, PLAN, check
from ..native_suite import load
from ..study.models import require

PAGE = PROJECT / "docs/TraceGuard_early.html"
CSV = PROJECT / "experiments/early_sessions.csv"
TEMPLATE = Path(__file__).with_name("page.html")


def render():
    data = load(RESULT)
    payload = dict(
        summary=data["summary"], sessions=data["sessions"], attempts=data["attempts"], plan=load(PLAN)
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


def verify():
    require(CSV.read_text(encoding="utf-8") == session_table(), "Outdated session table")
    require(PAGE.read_text(encoding="utf-8") == render(), "Outdated public results page")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    check()
    if args.check:
        verify()
    else:
        CSV.write_bytes(session_table().encode("utf-8"))
        PAGE.write_text(render(), encoding="utf-8")
    print(PAGE)
