"""Fresh task pairs for a forest calibrated on four earlier ETW studies."""

from .study import corpus, frozen, train
from .window import DATA, EXPANDED, EXPANDED_LOCK, HOLDOUT, NAMES, PATHS, SPEC
from ..collection_v2 import digest
from ..context.evidence import encode, inspect_trees
from ..native_suite import load
from ..study.models import require


def design():
    spec = load(HOLDOUT)
    tasks = spec["holdout"]
    history = (
        SPEC["train"]
        + SPEC["test"]
        + load(DATA / "activity_stress.json")["stress"]
        + load(DATA / "activity_matched.json")["matched"]
    )
    require(
        all(digest(DATA / file) == sha for file, sha in spec["inputs"].items())
        and len(set(history + tasks)) == 40
        and len(tasks) == 8
        and sorted(tasks) == sorted(job for group in spec["fractions"].values() for job in group)
        and spec["sessions"] == SPEC["sessions"]
        and spec["members"] == load(DATA / "reprod_capture.json")["unavailable"][:6],
        "Changed input or overlapping task groups",
    )
    return spec


def fit():
    design()
    old, _ = frozen()
    cases = []
    for n, phase in enumerate(("train", "test", "stress", "matched")):
        for case in corpus(phase, None if phase == "train" else old):
            cases.append(dict(case, group=n * 8 + case["group"]))
    model, lock = train(cases, mixed=True, expanded=True)
    lock["holdout_sha256"] = digest(HOLDOUT)
    return model, lock


def expanded():
    plan = design()
    model, lock = load(EXPANDED), load(EXPANDED_LOCK)
    require(
        lock["holdout_sha256"] == digest(HOLDOUT)
        and digest(EXPANDED) == lock["model_sha256"]
        and lock["processes"] == 512
        and lock["folds"] == 32
        and model["version"] == 3
        and model["names"] == NAMES
        and model["threshold"] == lock["thresholds"]["forest"]
        and 0 < model["threshold"] < 1,
        "Expanded forest or protocol changed",
    )
    inspect_trees(model["trees"], 100, 5, len(NAMES))
    return plan, model


def freeze():
    from .capture import read

    require(
        not any(p.exists() for p in (EXPANDED, EXPANDED_LOCK, PATHS["holdout"]))
        and not any(a["phase"] == "holdout" for a in read()["attempts"]),
        "Holdout already started",
    )
    model, lock = fit()
    with EXPANDED.open("xb") as file:
        file.write(encode(model).encode())
    with EXPANDED_LOCK.open("xb") as file:
        file.write(encode(dict(lock, model_sha256=digest(EXPANDED))).encode())
    expanded()
    print(lock["thresholds"], lock["oof"])


def results(cases, plan):
    from .matched import candidate
    from .report import ambiguity, collection
    from .study import scores
    from ..context.metrics import rates
    from ..context.evidence import evaluate

    mixed, _ = candidate()
    tasks = plan["holdout"]
    rows = []
    for case in cases:
        row = dict(session=case["session"], job=case["job"], loss=case["y"])
        windows = case["windows"]
        for method, name in (("original", "alert"), ("expanded", "second")):
            when = next((w["when"] for w in windows if w[name]), None)
            row[method] = int(when is not None)
            row[method + "_timely"] = when is not None and when < case["end"]
            row[method + "_ms"] = None if when is None else round(1000 * when / case["frequency"], 5)
        row["mixed"] = int(any(evaluate(mixed["trees"], w["x"]) >= mixed["threshold"] for w in windows))
        row["peak"] = int(any(scores(w["x"], {})["peak"] >= 0.40 for w in windows))
        rows.append(row)
    methods = ("original", "mixed", "expanded", "peak")
    metrics = {m: rates(rows, m, live=("original", "expanded")) for m in methods}
    old, new = metrics["original"], metrics["expanded"]
    tasks_detail = {
        job: {
            m: [sum(r[m] for r in rows if r["job"] == job + suffix) for suffix in ("_short", "_ok")]
            for m in methods
        }
        for job in tasks
    }
    return dict(
        sha256={p.name: digest(p) for p in (HOLDOUT, EXPANDED_LOCK, EXPANDED, PATHS["holdout"])},
        test=collection(PATHS["holdout"], cases),
        overall=metrics,
        coincident_inputs=ambiguity(cases, tasks),
        by_task_tp_fp=tasks_detail,
        meets_criterion=new["fp"] < old["fp"] and new["tp"] >= old["tp"],
        records=rows,
    )


def check(*, retrain=False, strict=False, local=False, write=False):
    from .capture import published
    from ..context.evidence import evaluate

    plan, model = expanded()
    if local:
        require(published("holdout") == PATHS["holdout"].read_bytes(), "Holdout receipts differ")
    cases = corpus("holdout", frozen()[0])
    if retrain or strict:
        other, meta = fit()
        lock = load(EXPANDED_LOCK)
        require(
            not strict or other == model and all(lock[k] == v for k, v in meta.items()),
            "Holdout refit differs",
        )
        differences = sum(
            any(evaluate(other["trees"], w["x"]) >= other["threshold"] for w in c["windows"])
            != any(w["second"] for w in c["windows"])
            for c in cases
        )
        print(
            f"Повторное обучение на 512 процессах. Изменилось решений на новых заданиях {differences}/{len(cases)}."
        )
    data = results(cases, plan)
    path = DATA / "activity_holdout_results.json"
    if write:
        import json

        path.write_text(json.dumps(data, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    require(load(path) == data, "Changed holdout results")
    print("Новые преобразования таблиц. Обнаружено и ложных тревог из 64 в каждом классе.")
    for name, row in data["overall"].items():
        print(f"{name:10s} {row['tp']:3d} {row['fp']:3d} {row['balanced_accuracy']:7.2%}")
    return data
