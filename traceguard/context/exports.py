"""Paired, independently validated report exports in Windows. Public verification is offline."""

import argparse
from collections import Counter, defaultdict
import json

from . import benign
from .export_fit import PLAN, PROTOCOL, MODEL, FREEZE, LOCAL, EVENTS, RESULTS, frozen, refit
from .features import RENAME, WRITE, replay
from .evidence import evaluate, original
from .learn import rule_volume
from .series import Series
from ..collection_v2 import digest
from ..early.public import score
from ..native_suite import load
from ..study.models import require

METHODS = ("previous", "forest", "candidate", "volume", "volume_refit", "tree2")
PAIRS = PROTOCOL["pairs"]


def counts(slot):
    sizes = PROTOCOL["counts"]
    return {
        job: sizes[(slot - 1 + i) % len(sizes)]
        for i, pair in enumerate(PAIRS)
        for job in (pair if slot % 2 else pair[::-1])
    }


def check_receipt(data, slot, group, label, count):
    require(
        set(data) == {"source", "expected", "exported", "retained", "files", "seed"}
        and all(type(v) is int for k, v in data.items() if k != "source")
        and benign.HEX.fullmatch(data["source"])
        and data["seed"] == PROTOCOL["seed"] + 100 * slot + group
        and data["files"] == count
        and 16 * count <= data["expected"] <= 44 * count,
        "Invalid export receipt",
    )
    rows, written, retained = (data[k] for k in ("expected", "exported", "retained"))
    if not label:
        valid = rows == written == retained
    elif group == 5:
        valid = written == rows and retained == rows - count
    elif group == 3:
        valid = written == retained == 0
    else:
        valid = written == retained and rows - 3 * count <= 4 * written <= rows
    require(valid, "Output validation disagrees with the task")


def evaluate_session(sample, slot, model, record):
    """Check all Windows scores. Compute comparator decisions on the exact same candidate windows."""
    jobs = counts(slot)
    cases = sample["cases"]
    require(
        set(sample) - {"attempts"} == {"slot", "frequency", "lost", "watcher_errors", "build", "cases"}
        and sample["slot"] == slot
        and sample["lost"] == 0
        and type(sample["watcher_errors"]) is int
        and sample["watcher_errors"] >= 0
        and len(sample["build"]) == 3
        and all(benign.HEX.fullmatch(v) for v in sample["build"])
        and len(set(c["program"] for c in cases.values())) == 1
        and list(cases) == list(jobs),
        "Incomplete reports, changed order or build",
    )
    baseline, cutoffs = benign.frozen()
    thresholds = record["thresholds"]
    for group, pair in enumerate(PAIRS):
        a, b = [cases[k]["output"] for k in pair]
        require(a["source"] == b["source"] and a["expected"] == b["expected"], "Different source records")
        for y, name in enumerate(pair):
            case = cases[name]
            check_receipt(case["output"], slot, group, y, jobs[name])
            events = case["events"]
            require(
                set(case) == {"events", "scores", "program", "output"}
                and benign.HEX.fullmatch(case["program"])
                and 0 < len(events) <= 16384
                and events[0][0] == 0
                and any(e[1] == WRITE for e in events)
                and sum(e[1] == RENAME for e in events) == jobs[name],
                "Missing observations for " + name,
            )
            windows = list(replay(events, sample["frequency"]))
            require(len(windows) == len(case["scores"]), "Inconsistent number of report decisions")
            alerts = dict.fromkeys(METHODS, False)
            for (i, x, v), (index, old, new, alert) in zip(windows, case["scores"]):
                previous = score(original(), x)
                candidate = evaluate(model["trees"], v)
                require(
                    i == index
                    and abs(old - previous) < 1e-12
                    and abs(new - candidate) < 1e-12
                    and alert is (candidate >= model["threshold"]),
                    "Windows and offline forest results differ",
                )
                alerts["previous"] |= previous >= 0.5
                alerts["candidate"] |= alert
                alerts["forest"] |= evaluate(baseline["trees"], v) >= cutoffs["forest"]
                volume = rule_volume(v)
                alerts["volume"] |= volume >= cutoffs["volume"]
                alerts["volume_refit"] |= volume >= thresholds["volume"]
                alerts["tree2"] |= evaluate(record["tree2"], v) >= thresholds["tree2"]
            yield dict(slot=slot, job=name, group=group, y=y, windows=len(windows), **alerts)


def series():
    return Series("exports", PLAN, MODEL, EVENTS, LOCAL, counts, frozen, evaluate_session)


def compare(records):
    sizes = [sum(r["y"] == y for r in records) for y in (0, 1)]
    require(min(sizes) > 0, "Both types of export are required")
    scores = {}
    for method in METHODS:
        fp, tp = [sum(r[method] for r in records if r["y"] == y) for y in (0, 1)]
        scores[method] = dict(
            tp=tp,
            fp=fp,
            fn=sizes[1] - tp,
            tn=sizes[0] - fp,
            balanced_accuracy=round((tp / sizes[1] + (sizes[0] - fp) / sizes[0]) / 2, 6),
        )
    pairs = {}
    for y, name in enumerate(("complete", "incomplete")):
        subset = [r for r in records if r["y"] == y]
        pairs[name] = dict(
            both=sum(r["forest"] and r["candidate"] for r in subset),
            forest_only=sum(r["forest"] and not r["candidate"] for r in subset),
            candidate_only=sum(r["candidate"] and not r["forest"] for r in subset),
            neither=sum(not r["forest"] and not r["candidate"] for r in subset),
        )
    before, after = scores["forest"], scores["candidate"]
    return dict(
        processes=len(records),
        scored=sum(r["windows"] > 0 for r in records),
        windows=sum(r["windows"] for r in records),
        metrics=scores,
        paired=pairs,
        improved=after["fp"] < before["fp"] and after["tp"] >= before["tp"],
    )


def collisions(sessions):
    """Descriptive bound for any fixed decision using only the ten-feature sequence.

    An identical sequence forces the same decision. Count the smaller class
    in each equivalence class once, even when it contains several pairs.
    """
    groups = defaultdict(Counter)
    equal_pairs = [0] * len(PAIRS)
    for session in sessions:
        for i, pair in enumerate(PAIRS):
            keys = []
            for label, job in enumerate(pair):
                events = session["cases"][job]["events"]
                key = tuple(tuple(v) for _, _, v in replay(events, session["frequency"]))
                groups[key][label] += 1
                keys.append(key)
            equal_pairs[i] += keys[0] == keys[1]
    lost = sum(min(c[0], c[1]) for c in groups.values())
    return dict(
        distinct_sequences=len(groups),
        conflicting_sequences=sum(len(c) > 1 for c in groups.values()),
        identical_pairs_by_task=equal_pairs,
        unavoidable_errors=lost,
        max_correct=2 * len(PAIRS) * len(sessions) - lost,
    )


def report(*, publish=False, local=False, retrain=False, exact=False):
    model, record = frozen()
    data = series().release() if publish else EVENTS.read_bytes()
    if local and not publish:
        require(series().release() == data, "Stored export evidence differs")
    sessions = [json.loads(line) for line in data.splitlines()]
    require(len(sessions) == PROTOCOL["sessions"], "Lost report sessions")
    processes = []
    for slot, s in enumerate(sessions, 1):
        processes.extend(evaluate_session(s, slot, model, record))
        require(
            type(s["attempts"]) is int
            and s["attempts"] > 0
            and s["build"] == sessions[0]["build"]
            and all(s["cases"][n]["program"] == sessions[0]["cases"][n]["program"] for n in s["cases"]),
            "Changed report workload or observer",
        )
    if publish:
        EVENTS.write_bytes(data)
    overall = compare(processes)
    result = dict(
        sha256={p.name: digest(p) for p in (PLAN, MODEL, FREEZE, EVENTS)},
        sessions=len(sessions),
        attempts=sum(s["attempts"] for s in sessions),
        lost=sum(s["lost"] for s in sessions),
        watcher_errors=sum(s["watcher_errors"] for s in sessions),
        overall=overall,
        post_hoc=collisions(sessions),
        tasks=[
            dict(jobs=pair, **compare([p for p in processes if p["group"] == i]))
            for i, pair in enumerate(PAIRS)
        ],
        decisions=processes,
    )
    if publish:
        RESULTS.write_bytes((json.dumps(result, indent=2, allow_nan=False) + "\n").encode())
    else:
        require(load(RESULTS) == result, "The report comparison changed")
    if retrain or exact:
        windows = (
            v
            for s in sessions
            for c in s["cases"].values()
            for _, _, v in replay(c["events"], s["frequency"])
        )
        print("Повторное обучение", refit(windows, exact=exact))
    print(
        "Экспорт таблиц. Запусков",
        len(processes),
        "решений",
        overall["windows"],
        "сигналы (TP, FP)",
        {k: (v["tp"], v["fp"]) for k, v in overall["metrics"].items()},
    )
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("check", "collect", "report"))
    parser.add_argument("--local", action="store_true", help="сверить первичные квитанции")
    parser.add_argument("--refit", action="store_true", help="переобучить модель")
    parser.add_argument("--exact", action="store_true", help="проверить точное совпадение весов")
    args = parser.parse_args()
    if args.command == "collect":
        series().collect()
    else:
        report(publish=args.command == "report", local=args.local, retrain=args.refit, exact=args.exact)


if __name__ == "__main__":
    main()
