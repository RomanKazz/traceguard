"""Compare every method on the same held-out processes. No parameter selection here."""

from collections import Counter, defaultdict
import csv
import io
import json
from statistics import median

from .features import DEV, TEST, MODEL, PLAN, PLAN_DATA, FREEZE, TABLE, RESULTS
from .learn import CALIBRATED, rule_volume
from .evidence import corpus, evaluate, inspect_trees, tasks
from ..collection_v2 import digest
from ..native_suite import load
from ..study.models import require

METHODS = ("previous", "suffix2", "suffix4", "unread", *CALIBRATED)
LIVE = ("previous", "forest")


def predict(window, frozen):
    x = window["x"]
    limits = frozen["thresholds"]
    return {
        "previous": window["base"] >= 0.5,
        "suffix2": window["old"][15] >= 2,
        "suffix4": window["old"][15] >= 4,
        "unread": x[2] < 0.5 and x[3] < 0.5,
        "volume": rule_volume(x) >= limits["volume"],
        **{k: evaluate(trees, x) >= limits[k] for k, trees in frozen["baselines"].items()},
        "forest": window["alert"],
    }


def decision(c, frozen):
    first = {}
    for w in c["windows"]:
        for name, alarm in predict(w, frozen).items():
            if alarm:
                first.setdefault(name, w["published"])
    _, _, n, delay, _ = tasks("test", c["session"])[c["job"]]
    result = dict(
        session=c["session"],
        job=c["job"],
        loss=c["y"],
        documents=n,
        pause_ms=delay,
        decisions=len(c["windows"]),
    )
    for name in METHODS:
        result[name] = int(name in first)
    # These are actual times for the two scores published together by Windows.
    # An offline rule has no measured publication time.
    for name in LIVE:
        result[name + "_timely"] = int(name in first and first[name] < c["end"])
        result[name + "_ms"] = (
            round(1000 * (first[name] - c["first"]) / c["frequency"], 5) if name in first else None
        )
    return result


def rates(rows, name, *, live=LIVE):
    pos = [r for r in rows if r["loss"]]
    neg = [r for r in rows if not r["loss"]]
    tp, fp = sum(r[name] for r in pos), sum(r[name] for r in neg)
    fn, tn = len(pos) - tp, len(neg) - fp
    data = dict(
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        recall=round(tp / len(pos), 8),
        false_positive_rate=round(fp / len(neg), 8),
        precision=round(tp / (tp + fp), 8) if tp + fp else None,
        balanced_accuracy=round((tp / len(pos) + tn / len(neg)) / 2, 8),
    )
    if name in live:
        times = [r[name + "_ms"] for r in pos if r[name]]
        data.update(
            timely=sum(r[name + "_timely"] for r in pos),
            median_ms_if_detected=round(median(times), 5) if times else None,
        )
    return data


def comparison(rows):
    return {name: rates(rows, name) for name in METHODS}


def ambiguity(cases):
    """Empirical upper bound for a deterministic function of the exact 10-input sequences."""
    labels = defaultdict(Counter)
    paired = defaultdict(dict)
    for c in cases:
        key = tuple(tuple(w["x"]) for w in c["windows"])
        labels[key][c["y"]] += 1
        if c["job"] in PLAN_DATA["test"][-1]:
            paired[c["session"]][c["y"]] = key
    minimum = sum(min(v[0], v[1]) for v in labels.values())
    return dict(
        equal_twin_sequences=sum(p[0] == p[1] for p in paired.values()),
        twins=len(paired),
        distinct_sequences=len(labels),
        conflicting_sequences=sum(bool(v[0] and v[1]) for v in labels.values()),
        unavoidable_errors=minimum,
        accuracy_ceiling=round(1 - minimum / len(cases), 8),
    )


def collection(path, cases):
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    return dict(
        sessions=len(rows),
        attempts=[s["attempts"] for s in rows],
        processes=len(cases),
        decisions=sum(len(c["windows"]) for c in cases),
        events=sum(len(c["events"]) for s in rows for c in s["cases"].values()),
        documents=sum(c["count"] for s in rows for c in s["cases"].values()),
        lost=sum(s["lost"] for s in rows),
        watcher_errors=sum(s["watcher_errors"] for s in rows),
    )


def generate():
    develop = {job for pair in PLAN_DATA["train"] for job in pair}
    held_out = {job for pair in PLAN_DATA["test"] for job in pair}
    require(
        not develop & held_out
        and len(develop) == 2 * len(PLAN_DATA["train"])
        and len(held_out) == 2 * len(PLAN_DATA["test"]),
        "Tasks overlap",
    )
    frozen = load(FREEZE)
    require(
        frozen["plan_sha256"] == digest(PLAN)
        and frozen["train_sha256"] == digest(DEV)
        and frozen["model_sha256"] == digest(MODEL)
        and frozen["thresholds"]["forest"] == load(MODEL)["threshold"]
        and set(frozen["thresholds"]) == set(CALIBRATED)
        and all(t in PLAN_DATA["cutoffs"] for t in frozen["thresholds"].values())
        and set(frozen["baselines"]) == {"tree2", "name_forest"},
        "Invalid calibration record",
    )
    inspect_trees(frozen["baselines"]["name_forest"], count=100, depth=5, width=3)
    inspect_trees(frozen["baselines"]["tree2"], count=1, depth=2, width=10)
    train, test = corpus(DEV, "train"), corpus(TEST, "test")
    require(
        frozen["processes"] == len(train)
        and frozen["folds"] == len(PLAN_DATA["train"])
        and frozen["decisions"] == sum(len(c["windows"]) for c in train),
        "Unexpected development size",
    )
    rows = sorted((decision(c, frozen) for c in test), key=lambda r: (r["session"], r["job"]))
    overall = comparison(rows)
    ordinary = [r for r in rows if r["job"] not in PLAN_DATA["test"][-1]]
    by_job = {}
    for pair in PLAN_DATA["test"]:
        for loss, job in enumerate(pair):
            batch = [r for r in rows if r["job"] == job]
            by_job[job] = dict(
                loss=loss,
                runs=len(batch),
                alerts={name: sum(r[name] for r in batch) for name in METHODS},
                timely={name: sum(r[name + "_timely"] for r in batch) for name in LIVE},
            )
    improved = sum(r["previous"] != r["loss"] == r["forest"] for r in rows)
    worse = sum(r["previous"] == r["loss"] != r["forest"] for r in rows)
    report = dict(
        version=1,
        freeze_sha256=digest(FREEZE),
        test_sha256=digest(TEST),
        train=collection(DEV, train),
        test=collection(TEST, test),
        overall=overall,
        by_job=by_job,
        without_twins=comparison(ordinary),
        previous_to_forest=dict(corrected=improved, regressed=worse, unchanged=len(rows) - improved - worse),
        coincident_inputs=ambiguity(test),
    )
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return report, buf.getvalue()


def publish(verify=True):
    report, table = generate()
    for path, content in ((RESULTS, json.dumps(report, indent=2, allow_nan=False) + "\n"), (TABLE, table)):
        if verify:
            require(path.read_bytes() == content.encode("utf-8"), f"Results differ: {path.name}")
        else:
            path.write_bytes(content.encode("utf-8"))
    return report
