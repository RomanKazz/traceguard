"""Prospective paired check. A previously held-out study is now candidate development data."""

from .study import (
    RULES,
    TRAIN,
    SPEC,
    MODEL,
    TEST,
    FOLLOW,
    FREEZE,
    PLAN,
    NAMES,
    followup,
    train,
    corpus,
    frozen,
)
from .window import DATA, MATCH_PLAN, MATCH, MIXED, MIX_LOCK, RESULTS, STRESS
from ..collection_v2 import digest
from ..context.evidence import encode, inspect_trees
from ..native_suite import load
from ..study.models import require

SUMMARY = DATA / "activity_matched_results.json"
CSV = DATA / "activity_matched.csv"


def design():
    plan = load(MATCH_PLAN)
    tasks = plan["matched"]
    previous = SPEC["train"] + SPEC["test"] + followup()["stress"]
    require(
        plan["inputs"]
        == {p.name: digest(p) for p in (PLAN, TRAIN, TEST, MODEL, FREEZE, STRESS, FOLLOW, RESULTS)}
        and plan["sessions"] == SPEC["sessions"] == 8
        and len(set(tasks)) == len(tasks) == 8
        and not set(tasks) & set(previous)
        and sorted(tasks) == sorted(job for group in plan["fractions"].values() for job in group),
        "Inputs or matched task design changed",
    )
    return plan


def fit():
    design()
    old, _ = frozen()
    # Do not train on the first held-out series or the final matched cases.
    development = corpus("train")
    extra = corpus("stress", old)
    shift = len(SPEC["train"])
    cases = development + [dict(c, group=c["group"] + shift) for c in extra]
    model, lock = train(cases, mixed=True)
    lock.update(matched_plan_sha256=digest(MATCH_PLAN), stress_sha256=digest(STRESS))
    return model, lock, cases


def candidate():
    design()
    model, lock = load(MIXED), load(MIX_LOCK)
    require(
        lock["matched_plan_sha256"] == digest(MATCH_PLAN)
        and lock["train_sha256"] == digest(TRAIN)
        and lock["stress_sha256"] == digest(STRESS)
        and lock["model_sha256"] == digest(MIXED)
        and lock["folds"] == 16
        and lock["processes"] == 256
        and model["names"] == NAMES
        and model["version"] == 3
        and model["threshold"] == lock["thresholds"]["forest"]
        and set(lock["thresholds"]) == {"forest", *RULES}
        and all(0 < t < 1 for t in lock["thresholds"].values()),
        "Changed mixed forest or inputs",
    )
    inspect_trees(model["trees"], 100, 5, len(NAMES))
    return model, lock


def freeze():
    from .capture import published, read

    require(
        not any(p.exists() for p in (MATCH, MIXED, MIX_LOCK))
        and not any(a["phase"] == "matched" for a in read()["attempts"]),
        "Matched series already started",
    )
    require(
        TRAIN.read_bytes() == published("train") and STRESS.read_bytes() == published("stress"),
        "Local development receipts differ",
    )
    model, lock, _ = fit()
    with MIXED.open("xb") as f:
        f.write(encode(model).encode())
    lock["model_sha256"] = digest(MIXED)
    with MIX_LOCK.open("xb") as f:
        f.write(encode(lock).encode())
    candidate()
    print("Смешанное обучение", lock["thresholds"], lock["oof"])


def verify_pairs(cases):
    pairs = {}
    for c in cases:
        key = (c["session"] - 1) % 4, c["job"]
        pair = pairs.setdefault(key, {})
        require(c["variable"] not in pair, "Duplicate format")
        pair[c["variable"]] = c
    require(len(pairs) == 64 and all(set(p) == {False, True} for p in pairs.values()), "Missing format pair")
    for pair in pairs.values():
        a, b = pair[False], pair[True]
        require(
            a["source"] != b["source"]
            and a["logical"] == b["logical"]
            and a["y"] == b["y"]
            and a["requested"] == b["requested"],
            "Formatting changed records or auxiliary actions",
        )


def comparison(rows):
    from .report import METHODS, rates

    methods = ("original", "eligible", *METHODS, "mixed", "volume_mixed", "peak_mixed")

    def metrics(subset):
        return {key: rates(subset, key, live=("forest", "mixed")) for key in methods}

    by_format = {
        key: metrics([r for r in rows if r["variable"] == i]) for i, key in enumerate(("uniform", "variable"))
    }
    pairs = {((r["session"] - 1) % 4, r["job"], r["variable"]): r for r in rows}
    changes = {}
    for key in methods:
        diffs = [
            (r, pairs[slot, job, 1])
            for (slot, job, v), r in pairs.items()
            if not v and r[key] != pairs[slot, job, 1][key]
        ]
        changes[key] = dict(
            switched=len(diffs),
            corrected=sum(a[key] != a["loss"] for a, b in diffs),
            regressed=sum(a[key] == a["loss"] for a, b in diffs),
        )
    improvements = {
        key: dict(
            corrected=sum(r[key] != r["loss"] == r["mixed"] for r in rows),
            regressed=sum(r[key] == r["loss"] != r["mixed"] for r in rows),
        )
        for key in methods
        if key != "mixed"
    }
    by_task = {}
    for job in design()["matched"]:
        group = [r for r in rows if r["job"] in (job + "_ok", job + "_short")]
        by_task[job] = {k: [sum(r[k] for r in group if r["loss"] == y) for y in (1, 0)] for k in methods}
    return dict(
        overall=metrics(rows),
        by_format=by_format,
        uniform_to_variable=changes,
        to_mixed=improvements,
        by_task_tp_fp=by_task,
    )


def refit(model, lock, test, strict):
    from ..context.evidence import evaluate

    fitted, meta, development = fit()
    require(meta == {k: v for k, v in lock.items() if k != "model_sha256"}, "Mixed calibration changed")
    exact = fitted == model
    require(not strict or exact, "Mixed forest parameters differ")
    if not exact:
        for c in development + test:
            for w in c["windows"]:
                a, b = (evaluate(m["trees"], w["x"]) >= m["threshold"] for m in (model, fitted))
                require(a == b, "Refit changed a mixed model decision")
    print("Смешанное обучение. Совпадение параметров", exact)


def replay_logs(model, lock):
    """Descriptive only. No threshold choices on the reused logs."""
    import hashlib
    from .archive import records, FREQUENCY
    from .study import scores

    results = []
    for row, ref in records():
        bits = bytearray()
        first = {}
        prior = ref["alerts"]["forest"]
        for pos, part in enumerate(row["instances"]):
            for (index, v), tick in zip(part["windows"], part["elapsed"]):
                values = scores(v, {"forest": model["trees"]})
                bits.append(values["forest"] >= model["threshold"])
                for key, limit in lock["thresholds"].items():
                    if values[key] >= limit and key not in first:
                        first[key] = dict(
                            instance=pos,
                            event=index,
                            window=len(bits),
                            ms_from_first_rename=round(tick * 1000 / FREQUENCY, 4),
                        )
        results.append(
            dict(
                member=row["member"],
                first=first,
                windows=len(bits),
                decisions=hashlib.sha256(bits).hexdigest(),
                combined=None if prior is None else {k: prior or k in first for k in lock["thresholds"]},
            )
        )
    valid = [r for r in results if r["combined"] is not None]
    return dict(
        known=len(valid),
        combined_alerts={k: sum(r["combined"][k] for r in valid) for k in lock["thresholds"]},
        records=results,
    )


def check(*, local=False, retrain=False, strict=False, write=False):
    import csv
    import io
    import json
    from . import report

    original, reference = frozen()
    model, lock = candidate()
    if local:
        from .capture import published

        require(published("matched") == MATCH.read_bytes(), "Local matched receipts differ")
    test = corpus("matched", original)
    verify_pairs(test)
    if retrain or strict:
        refit(model, lock, test, strict)
    classify, previous = report.scorer(original, reference, mixed=(model, lock))
    methods = (*report.METHODS, "mixed", "volume_mixed", "peak_mixed")
    rows = [report.decision(c, classify, previous, methods=methods) for c in test]
    result = dict(
        sha256={p.name: digest(p) for p in (MATCH_PLAN, MIXED, MIX_LOCK, MATCH)},
        test=report.collection(MATCH, test),
        **comparison(rows),
        coincident_inputs=report.ambiguity(test, design()["matched"]),
        reused_logs=replay_logs(model, lock),
    )
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    for path, text in (
        (SUMMARY, json.dumps(result, indent=2, allow_nan=False) + "\n"),
        (CSV, buf.getvalue()),
    ):
        if write:
            path.write_bytes(text.encode())
        else:
            require(path.read_bytes() == text.encode(), f"Matched results differ: {path.name}")
    print("Парная проверка форматирования, 128 запусков. Обнаружено и ложных из 64 в каждом классе.")
    for key in ("forest", "mixed", "volume", "peak", "volume_mixed", "peak_mixed", "tree2"):
        r = result["overall"][key]
        print(f"{key:14} {r['tp']:>3}  {r['fp']:>3}  {r['balanced_accuracy']:.2%}")
    return result
