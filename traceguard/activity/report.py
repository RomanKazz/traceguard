"""Report one vote per process (ETW) or attributed run (PML). No model selection."""

from collections import Counter, defaultdict
import csv
import hashlib
import io
import json
import struct

from . import archive
from .study import RULES, LEARNED, TRANSFER, corpus, frozen, followup, scores
from .window import DATA, SPEC, PLAN, MODEL, FREEZE, TRAIN, TEST, RESULTS, FOLLOW, STRESS, PATHS, replay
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


def scorer(model, lock, *, mixed=None):
    transfer = load(TRANSFER)
    trees = dict(forest=model["trees"], transfer=transfer["trees"], **lock["other"])
    limits = dict(transfer=transfer["threshold"], **lock["thresholds"])
    if mixed:
        trees["mixed"] = mixed[0]["trees"]
        limits["mixed"] = mixed[0]["threshold"]
        limits.update({k + "_mixed": mixed[1]["thresholds"][k] for k in RULES})
    # Keep ties in the published comparison order even when extra models are enabled.
    order = (*METHODS, "mixed", "volume_mixed", "peak_mixed") if mixed else METHODS

    def classify(v):
        values = scores(v, trees)
        if mixed:
            values.update({k + "_mixed": values[k] for k in RULES})
        return {key: values[key] >= limits[key] for key in order}

    def original(v):
        return evaluate(transfer["trees"], v) >= transfer["threshold"]

    return classify, original


def decision(c, classify, original, *, methods=METHODS):
    matched = c.get("variable") is not None
    live = ("forest", "mixed") if matched else ("forest", "tree2") if c["stress"] else ("forest",)
    first = {}
    alerts = {k: 0 for k in methods}
    for w in c["windows"]:
        decisions = classify(w["x"])
        require(decisions["forest"] is w["alert"], "Different online and offline decisions")
        if len(live) > 1:
            require(decisions[live[1]] is w["second"], "Different online and offline secondary decisions")
        for key in methods:
            alerts[key] |= int(decisions[key])
        for key in live:
            if decisions[key]:
                first.setdefault(key, w["when"])
    prior = int(any(map(original, c["legacy"])))
    slot, group = c["session"], c["group"]
    result = dict(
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
    )
    if matched:
        result["variable"] = int(c["variable"])
    for key in live:
        result[key + "_timely"] = int(key in first and first[key] < c["end"])
        result[key + "_ms"] = round(1000 * first[key] / c["frequency"], 5) if key in first else None
    return result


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


def ambiguity(cases, tasks):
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
            for i, job in enumerate(tasks)
        },
    )


def collection(path, cases):
    sessions = [json.loads(line) for line in path.read_bytes().splitlines()]
    # A portable check on *all* model inputs, including the unscored training series.
    inputs = hashlib.sha256()
    for c in sorted(cases, key=lambda c: (c["session"], c["job"])):
        for w in c["windows"]:
            inputs.update(struct.pack("<20f", *w["x"]))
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
        inputs_sha256=inputs.hexdigest(),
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
    bits, tree = bytearray(), bytearray()
    for instance, part in enumerate(row["instances"]):
        for (index, v), tick in zip(part["windows"], part["elapsed"]):
            decisions = classify(v)
            bits.append(decisions["forest"])
            tree.append(decisions["tree2"])
            for name, hit in decisions.items():
                if hit:
                    counts[name] += 1
                    if name not in first:
                        first[name] = dict(
                            instance=instance,
                            event=index,
                            window=len(bits),
                            ms_from_first_rename=round(tick * 1000 / archive.FREQUENCY, 4),
                        )
    return dict(
        member=row["member"],
        instances=len(row["instances"]),
        original_scored=active,
        original_alert=old,
        windows=len(bits),
        positive_windows={k: counts[k] for k in METHODS},
        first=first,
        decision_sha256=hashlib.sha256(bits).hexdigest(),
        tree_sha256=hashlib.sha256(tree).hexdigest(),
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


def process_results(path, cases, tasks, classify, original):
    rows = [decision(c, classify, original) for c in cases]
    live = ("forest", "tree2") if path == STRESS else ("forest",)
    methods = ("original", "eligible", *METHODS, "combined")
    by_task = {}
    for i, job in enumerate(tasks):
        group = [r for r, c in zip(rows, cases) if c["group"] == i]
        by_task[job] = {k: [sum(r[k] for r in group if r["loss"] == y) for y in (1, 0)] for k in methods}
    by_pause = {
        str(gap): {k: rates([r for r in rows if r["pause_ms"] == gap], k, live=live) for k in live}
        for gap in SPEC["gap_ms"]
    }
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    summary = dict(
        test=collection(path, cases),
        overall={k: rates(rows, k, live=live) for k in methods},
        changes_to_forest=paired(rows),
        by_task_tp_fp=by_task,
        by_pause_ms=by_pause,
        coincident_inputs=ambiguity(cases, tasks),
    )
    return summary, buf.getvalue()


def diagnostics(model, lock, train, test, stress):
    """Post hoc. Which processes visit the right branch? How sensitive is the forest to the last three inputs?"""
    feature, split, *_ = lock["other"]["tree2"][0][0]
    deltas = {}
    for key, cases in (("train", train), ("test", test), ("stress", stress)):
        right = [0, 0]
        changed = [0, 0]
        for c in cases:
            values = (struct.unpack("<f", struct.pack("<f", w["x"][feature]))[0] for w in c["windows"])
            right[c["y"]] += any(x > split for x in values)
            if key != "train":
                masked = any(
                    evaluate(model["trees"], w["x"][:17] + [0] * 3) >= model["threshold"]
                    for w in c["windows"]
                )
                changed[c["y"]] += masked != any(w["alert"] for w in c["windows"])
        deltas[key] = dict(
            right_by_class=right, changed_after_mask_by_class=None if key == "train" else changed
        )
    return dict(feature=model["names"][feature], threshold=split, processes=deltas)


def generate(model, lock, train, test, stress):
    classify, original = scorer(model, lock)
    training = collection(TRAIN, train)
    held, table = process_results(TEST, test, SPEC["test"], classify, original)
    follow, second = process_results(STRESS, stress, followup()["stress"], classify, original)
    require(
        training["build"] == held["test"]["build"]
        and lock["processes"] == len(train)
        and lock["folds"] == len(SPEC["train"])
        and not set(SPEC["test"]) & set(SPEC["train"]),
        "Inputs or study design changed",
    )
    paths = (
        PLAN,
        TRAIN,
        FREEZE,
        MODEL,
        TEST,
        FOLLOW,
        STRESS,
        TRANSFER,
        PRIOR_TEST,
        BENIGN,
        EXPORT,
        archive.VECTORS,
        archive.CLOCK,
        archive.PREVIOUS,
    )
    result = dict(
        sha256={p.name: digest(p) for p in paths},
        train=training,
        **held,
        followup=follow,
        post_hoc=diagnostics(model, lock, train, test, stress),
        earlier_etw=controls(original),
        reused_logs=historical(classify),
    )
    return result, table, second


def publish(verify=True, *, retrain=False, strict=False, local=False):
    model, lock = frozen()
    train, test, stress = corpus("train"), corpus("test", model), corpus("stress", model)
    if local:
        from .capture import published

        for phase in ("train", "test", "stress"):
            require(published(phase) == PATHS[phase].read_bytes(), "Local ETW evidence changed")
    if retrain or strict:
        from .study import refit

        refit(model, lock, train, test + stress, strict)
    result, table, second = generate(model, lock, train, test, stress)
    for path, content in (
        (RESULTS, json.dumps(result, indent=2, allow_nan=False) + "\n"),
        (TABLE, table),
        (DATA / "activity_stress.csv", second),
    ):
        if verify:
            require(path.read_bytes() == content.encode("utf-8"), f"Activity results differ: {path.name}")
        else:
            path.write_bytes(content.encode("utf-8"))
    return result
