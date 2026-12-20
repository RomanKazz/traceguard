"""Report one vote per process (ETW) or attributed run (PML). No model selection."""

from collections import Counter, defaultdict
import csv
import hashlib
import io
import json

from . import archive
from .study import RULES, LEARNED, TRANSFER, corpus, frozen, scores
from .window import DATA, SPEC, PLAN, MODEL, FREEZE, TRAIN, TEST, RESULTS, replay
from ..collection_v2 import digest
from ..context.evidence import evaluate
from ..context.features import TEST as PRIOR_TEST, replay as forward
from ..context.metrics import rates
from ..native_suite import load
from ..study.models import require

METHODS = ("transfer", *RULES, *LEARNED)
TABLE = DATA / "activity_sessions.csv"
BENIGN = DATA / "benign_transfer_events.jsonl"
EXPORT = DATA / "export_events.jsonl"


def scorer(model, lock):
    transfer = load(TRANSFER)
    trees = dict(forest=model["trees"], transfer=transfer["trees"], **lock["other"])
    limits = dict(transfer=transfer["threshold"], **lock["thresholds"])

    def classify(v):
        values = scores(v, trees)
        return {key: values[key] >= limits[key] for key in METHODS}

    def original(v):
        return evaluate(transfer["trees"], v) >= transfer["threshold"]

    return classify, original


def decision(c, classify, original):
    first = None
    alerts = {k: 0 for k in METHODS}
    for w in c["windows"]:
        decisions = classify(w["x"])
        require(decisions["forest"] is w["alert"], "Different online and offline decisions")
        for key in METHODS:
            alerts[key] |= int(decisions[key])
        if first is None and w["alert"]:
            first = w["when"]
    prior = int(any(map(original, c["legacy"])))
    slot, group = c["session"], c["group"]
    return dict(
        session=slot,
        job=c["job"],
        loss=c["y"],
        documents=SPEC["counts"][(slot - 1 + group) % 4],
        pause_ms=SPEC["gap_ms"][(slot - 1 + 3 * group) % 4],
        decisions=len(c["windows"]),
        original=prior,
        eligible=int(bool(c["windows"])),
        **alerts,
        combined=prior | alerts["forest"],
        forest_timely=int(first is not None and first < c["end"]),
        forest_ms=round(1000 * first / c["frequency"], 5) if first is not None else None,
    )


def paired(rows):
    return {
        k: dict(
            corrected=sum(r[k] != r["loss"] == r["forest"] for r in rows),
            regressed=sum(r[k] == r["loss"] != r["forest"] for r in rows),
            disagreements=sum(r[k] != r["forest"] for r in rows),
        )
        for k in METHODS
        if k != "forest"
    }


def ambiguity(cases):
    groups = defaultdict(Counter)
    paired = defaultdict(dict)
    for c in cases:
        sequence = tuple(tuple(w["x"]) for w in c["windows"])
        groups[sequence][c["y"]] += 1
        paired[c["session"], c["group"]][c["y"]] = sequence
    minimum = sum(min(labels[0], labels[1]) for labels in groups.values())
    return dict(
        distinct_sequences=len(groups),
        unavoidable_errors=minimum,
        accuracy_ceiling=round(1 - minimum / len(cases), 8),
        equal_pairs={
            job: sum(pair[0] == pair[1] for (_, g), pair in paired.items() if g == i)
            for i, job in enumerate(SPEC["test"])
        },
    )


def collection(path, cases):
    sessions = [json.loads(line) for line in path.read_bytes().splitlines()]
    aux = {}
    for i, name in enumerate(SPEC["events"][5:]):
        aux[name] = dict(
            scheduled=sum(c["requested"][i] for c in cases),
            seen_when_scheduled=sum(c["requested"][i] and c["observed"][i] > 0 for c in cases),
            seen_when_unscheduled=sum(not c["requested"][i] and c["observed"][i] > 0 for c in cases),
            events=sum(c["observed"][i] for c in cases),
        )
    return dict(
        sessions=len(sessions),
        attempts=[r["attempts"] for r in sessions],
        build=sessions[0]["build"],
        lost=sum(r["lost"] for r in sessions),
        watcher_errors=sum(r["watcher_errors"] for r in sessions),
        processes=len(cases),
        events=sum(len(c["events"]) for s in sessions for c in s["cases"].values()),
        documents=sum(c["proof"]["count"] for s in sessions for c in s["cases"].values()),
        original_windows=sum(len(c["legacy"]) for c in cases),
        decisions=sum(len(c["windows"]) for c in cases),
        ancillary=aux,
    )


def controls(original):
    """Only check eligibility. These earlier files do not contain process or registry data."""
    full = {pair[0] for pair in load(DATA / "export_generalization.json")["pairs"]}
    report = {}
    for path in (PRIOR_TEST, BENIGN, EXPORT):
        rows = []
        for line in path.read_bytes().splitlines():
            session = json.loads(line)
            for name, c in session["cases"].items():
                e, freq = c["events"], session["frequency"]
                windows = sum(1 for _ in replay(e, freq))
                require(not windows, "Historical file stream now needs unavailable ancillary data")
                benign = (
                    c["preserved"] == c["count"] if path == PRIOR_TEST else path == BENIGN or name in full
                )
                prior = any(original(v) for _, _, v in forward(e, freq))
                rows.append((benign, prior, windows))
        report[path.stem] = dict(
            processes=len(rows),
            preserved=sum(a for a, _, _ in rows),
            original_alerts=sum(b for _, b, _ in rows),
            original_fp=sum(a and b for a, b, _ in rows),
            additional_windows=sum(w for _, _, w in rows),
        )
    return report


def examined(row, ref, classify):
    """The very same logs that motivated the new direction, never a new independent test."""
    old = ref["alerts"]["forest"]
    require(
        (old is None) == (ref["status"] == "unattributed") == (not row["instances"]),
        "Unknown attribution changed",
    )
    active = ref["status"] == "scored"
    counts = Counter()
    first = {}
    bits = bytearray()
    for instance, part in enumerate(row["instances"]):
        for index, v in part["windows"]:
            decisions = classify(v)
            bits.append(decisions["forest"])
            for name, hit in decisions.items():
                if hit:
                    counts[name] += 1
                    first.setdefault(name, [instance, index, len(bits)])
    return dict(
        member=row["member"],
        instances=len(row["instances"]),
        original_scored=active,
        original_alert=old,
        windows=len(bits),
        positive_windows={k: counts[k] for k in METHODS},
        first=first,
        decision_sha256=hashlib.sha256(bits).hexdigest(),
        combined=None if old is None else old or bool(counts["forest"]),
    )


def historical(classify):
    logs = [examined(row, ref, classify) for row, ref in archive.records()]
    valid = [r for r in logs if r["original_alert"] is not None]
    return dict(
        logs=len(logs),
        instances=sum(r["instances"] for r in logs),
        known=len(valid),
        unknown=[r["member"] for r in logs if r["original_alert"] is None],
        original_scored=sum(r["original_scored"] for r in valid),
        scored=sum(r["windows"] > 0 for r in valid),
        combined_scored=sum(r["original_scored"] or r["windows"] > 0 for r in valid),
        windows=sum(r["windows"] for r in valid),
        original_alerts=sum(r["original_alert"] for r in valid),
        alerts={k: sum(k in r["first"] for r in valid) for k in METHODS},
        combined_alerts={k: sum(r["original_alert"] or k in r["first"] for r in valid) for k in METHODS},
        records=logs,
    )


def generate(model, lock, train, test):
    training, held = collection(TRAIN, train), collection(TEST, test)
    require(
        training["build"] == held["build"]
        and lock["processes"] == len(train)
        and lock["folds"] == len(SPEC["train"])
        and not set(SPEC["test"]) & set(SPEC["train"]),
        "Inputs or study design changed",
    )
    classify, original = scorer(model, lock)
    rows = [decision(c, classify, original) for c in test]
    methods = ("original", "eligible", *METHODS, "combined")
    overall = {name: rates(rows, name) for name in methods}
    by_task = {}
    for i, job in enumerate(SPEC["test"]):
        group = [r for r, c in zip(rows, test) if c["group"] == i]
        by_task[job] = {k: [sum(r[k] for r in group if r["loss"] == y) for y in (1, 0)] for k in methods}
    by_pause = {
        str(gap): rates([r for r in rows if r["pause_ms"] == gap], "forest") for gap in SPEC["gap_ms"]
    }
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    paths = (
        PLAN,
        TRAIN,
        FREEZE,
        MODEL,
        TEST,
        TRANSFER,
        PRIOR_TEST,
        BENIGN,
        EXPORT,
        archive.VECTORS,
        archive.PREVIOUS,
    )
    result = dict(
        sha256={p.name: digest(p) for p in paths},
        train=training,
        test=held,
        overall=overall,
        changes_to_forest=paired(rows),
        by_task_tp_fp=by_task,
        by_pause_ms=by_pause,
        coincident_inputs=ambiguity(test),
        earlier_etw=controls(original),
        reused_logs=historical(classify),
    )
    return result, buf.getvalue()


def publish(verify=True, *, retrain=False, strict=False, local=False):
    model, lock = frozen()
    train, test = corpus("train"), corpus("test", model)
    if local:
        from .capture import published

        for phase, path in (("train", TRAIN), ("test", TEST)):
            require(published(phase) == path.read_bytes(), "Local ETW evidence changed")
    if retrain or strict:
        from .study import refit

        refit(model, lock, train, test, strict)
    result, table = generate(model, lock, train, test)
    for path, content in ((RESULTS, json.dumps(result, indent=2, allow_nan=False) + "\n"), (TABLE, table)):
        if verify:
            require(path.read_bytes() == content.encode("utf-8"), f"Activity results differ: {path.name}")
        else:
            path.write_bytes(content.encode("utf-8"))
    return result
