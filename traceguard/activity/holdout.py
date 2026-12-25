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


if __name__ == "__main__":
    freeze()
